"""Deterministic redaction, path-normalization and artifact-pairing contract tests."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

import build
from tools import safe_logd

SOURCE = 'cafebabe' + '12345678' * 4
TREE = 'abcdef12' * 5


class DiagnosticPairError(AssertionError):
    """Raised when diagnostic metadata and its encrypted artifact do not form a valid pair."""


def verify_diagnostic_pair(metadata_path: Path) -> tuple[dict, dict[str, str]]:
    """Verify metadata redaction/path rules and that the JSON pairs with its .logd archive."""
    metadata_path = Path(metadata_path)
    if not metadata_path.is_file() or metadata_path.is_symlink():
        raise DiagnosticPairError(f"diagnostic metadata JSON is missing: {metadata_path}")
    try:
        report = json.loads(metadata_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise DiagnosticPairError(f"diagnostic metadata JSON is invalid: {metadata_path}") from error
    if not isinstance(report, dict) or report.get('format') != safe_logd.FORMAT:
        raise DiagnosticPairError('diagnostic metadata does not declare the expected format')

    logd_value = report.get('diagnostic_logd')
    if isinstance(logd_value, str):
        refs = [logd_value]
    elif isinstance(logd_value, list) and logd_value:
        refs = logd_value
    else:
        raise DiagnosticPairError('diagnostic metadata has no diagnostic_logd artifact reference')

    root = build.ROOT.resolve()
    diagnostic_dir = build.DIAGNOSTIC_DIR.resolve()
    artifact_hashes = report.get('artifact_sha256') or {}
    chunks: list[bytes] = []
    for ref in refs:
        if (not isinstance(ref, str) or not ref.startswith('diagnostic/')
                or '\\' in ref or ref.startswith('/') or PureWindowsPath(ref).drive
                or '..' in Path(ref).parts):
            raise DiagnosticPairError(f"diagnostic artifact path is not repository-relative POSIX: {ref!r}")
        archive = root / ref
        if not archive.is_file() or archive.is_symlink():
            raise DiagnosticPairError(f"diagnostic logd artifact is missing: {ref}")
        try:
            archive.resolve().relative_to(diagnostic_dir)
        except ValueError as error:
            raise DiagnosticPairError(f"diagnostic artifact resolves outside diagnostic/: {ref}") from error
        data = archive.read_bytes()
        if not data:
            raise DiagnosticPairError(f"diagnostic logd artifact is empty: {ref}")
        expected_hash = artifact_hashes.get(ref)
        if expected_hash != hashlib.sha256(data).hexdigest():
            raise DiagnosticPairError(f"diagnostic logd artifact does not match metadata hash: {ref}")
        chunks.append(data)

    key = report.get('password')
    if not isinstance(key, str) or not key:
        raise DiagnosticPairError('diagnostic metadata does not contain a decryption key')
    archive_data = b''.join(chunks)
    if len(refs) == 1:
        archive_path = root / refs[0]
        texts = _unpack_and_verify(archive_path, key, report)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            joined = Path(tmp) / 'reassembled.logd'
            joined.write_bytes(archive_data)
            texts = _unpack_and_verify(joined, key, report)
    return report, texts


def _unpack_and_verify(archive_path: Path, key: str, report: dict) -> dict[str, str]:
    try:
        texts = safe_logd.unpack_diagnostic_texts(archive_path, key)
    except ValueError as error:
        raise DiagnosticPairError(
            f"diagnostic logd artifact does not decrypt with metadata password: {error}"
        ) from error
    expected_files = report.get('files')
    if isinstance(expected_files, dict):
        for name, metadata in expected_files.items():
            actual = hashlib.sha256(texts[name].encode('utf-8')).hexdigest()
            expected = metadata.get('sha256') if isinstance(metadata, dict) else None
            if expected != actual:
                raise DiagnosticPairError(f"diagnostic decrypted content does not match metadata: {name}")
    return texts


class DiagnosticRedactionContractTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / 'repo'
        self.root.mkdir()
        self.diag = self.root / 'diagnostic'
        self.metadata = self.diag / 'build-cafebabe.json'
        for mocked in (
            patch.object(build, 'ROOT', self.root),
            patch.object(build, 'DIAGNOSTIC_DIR', self.diag),
            patch.object(build, 'current_source_commit', return_value=SOURCE),
            patch.object(build, 'current_source_tree', return_value=TREE),
            patch.object(build, 'require_clean_source'),
            patch.object(build, 'commit_diagnostic_artifacts', return_value=True),
            patch.object(build.subprocess, 'run', side_effect=AssertionError('no executable or git mutation')),
            patch.object(build.Path, 'home', return_value=self.root.parent / 'fixture-home'),
            patch.object(build.tempfile, 'gettempdir', return_value=str(self.root.parent / 'fixture-temp')),
            patch.object(build.getpass, 'getuser', return_value='fixture-user'),
            patch.object(build.platform, 'node', return_value='fixture-host'),
            patch.object(build.platform, 'system', return_value='FixtureOS'),
            patch.object(build.platform, 'machine', return_value='fixture-arch'),
        ):
            mocked.start()
            self.addCleanup(mocked.stop)

    def generate(self, output='synthetic compiler output'):
        return build.generate_logd(
            [('backend', True, 0.2, output, str(self.root / 'backend/target/backend'))],
            source_commit=SOURCE,
        )

    def test_metadata_artifact_paths_are_repository_relative_posix(self):
        self.assertTrue(self.generate())
        report = json.loads(self.metadata.read_text(encoding='utf-8'))

        self.assertEqual(report['diagnostic_logd'], 'diagnostic/build-cafebabe.logd')
        self.assertEqual(report['modules'][0]['artifact'], 'backend/target/backend')
        for value in (report['diagnostic_logd'], *report['artifact_sha256']):
            self.assertNotIn('\\', value)
            self.assertFalse(Path(value).is_absolute())
            self.assertFalse(PureWindowsPath(value).drive)
            self.assertTrue(value.startswith('diagnostic/'))
        self.assertTrue((self.root / report['diagnostic_logd']).is_file())

    def test_metadata_does_not_leak_local_identity_paths_or_secrets(self):
        private_values = [
            str(self.root),
            str(self.root.parent / 'fixture-home'),
            str(self.root.parent / 'fixture-temp'),
            'fixture-host',
            'fixture-user',
        ]
        output = ' '.join(private_values) + ' API_KEY=synthetic-secret Authorization: Bearer synthetic-bearer-token'
        self.assertTrue(self.generate(output))
        raw = self.metadata.read_text(encoding='utf-8')
        for private in (*private_values, 'synthetic-secret', 'synthetic-bearer-token'):
            self.assertNotIn(private, raw)
        report = json.loads(raw)
        self.assertEqual(report['modules'][0]['artifact'], 'backend/target/backend')
        self.assertNotIn('fixture-', json.dumps(report))

    def test_repo_relative_metadata_path_normalizes_and_rejects_escapes(self):
        inside = self.root / 'backend' / 'target' / 'app'
        self.assertEqual(build.repo_relative_metadata_path(str(inside)), 'backend/target/app')
        self.assertEqual(build.repo_relative_metadata_path('backend/target/app'), 'backend/target/app')
        forward_slash_inside = str(self.root).replace('\\', '/') + '/backend/app'
        self.assertEqual(build.repo_relative_metadata_path(forward_slash_inside), 'backend/app')
        self.assertIsNone(build.repo_relative_metadata_path(str(self.root.parent / 'outside' / 'app')))
        self.assertIsNone(build.repo_relative_metadata_path('../escape'))
        self.assertIsNone(build.repo_relative_metadata_path(r'C:\Users\Alice\secret.exe'))

    def test_verifier_accepts_matching_metadata_and_logd(self):
        self.assertTrue(self.generate())
        report, texts = verify_diagnostic_pair(self.metadata)
        self.assertEqual(report['diagnostic_logd'], 'diagnostic/build-cafebabe.logd')
        self.assertEqual(set(texts), set(safe_logd.REQUIRED_FILES))
        self.assertIn('source_commit: ' + SOURCE, texts['build-summary.txt'])

    def test_verifier_fails_clearly_when_metadata_json_is_missing(self):
        with self.assertRaisesRegex(DiagnosticPairError, 'metadata JSON is missing'):
            verify_diagnostic_pair(self.diag / 'build-cafebabe.json')

    def test_verifier_fails_clearly_when_logd_artifact_is_missing(self):
        self.assertTrue(self.generate())
        (self.root / 'diagnostic/build-cafebabe.logd').unlink()
        with self.assertRaisesRegex(DiagnosticPairError, 'logd artifact is missing'):
            verify_diagnostic_pair(self.metadata)

    def test_verifier_fails_clearly_when_artifact_hash_is_mismatched(self):
        self.assertTrue(self.generate())
        archive = self.root / 'diagnostic/build-cafebabe.logd'
        tampered = bytearray(archive.read_bytes())
        tampered[-1] ^= 1
        archive.write_bytes(bytes(tampered))
        with self.assertRaisesRegex(DiagnosticPairError, 'does not match metadata hash'):
            verify_diagnostic_pair(self.metadata)

    def test_verifier_fails_clearly_when_archive_and_password_are_mismatched(self):
        self.assertTrue(self.generate())
        report = json.loads(self.metadata.read_text(encoding='utf-8'))
        other_key = safe_logd.pack_diagnostic_texts(
            self.root / 'other.logd', {name: 'other' for name in safe_logd.REQUIRED_FILES}
        )
        report['password'] = other_key
        self.metadata.write_text(json.dumps(report), encoding='utf-8')
        with self.assertRaisesRegex(DiagnosticPairError, 'does not decrypt with metadata password'):
            verify_diagnostic_pair(self.metadata)

    def test_verifier_rejects_non_relative_or_escaping_artifact_references(self):
        self.assertTrue(self.generate())
        original = json.loads(self.metadata.read_text(encoding='utf-8'))
        for bad_ref in ('/absolute/build.logd', 'diagnostic\\build.logd', '../outside.logd', 'build.logd'):
            report = dict(original)
            report['diagnostic_logd'] = bad_ref
            self.metadata.write_text(json.dumps(report), encoding='utf-8')
            with self.subTest(ref=bad_ref), self.assertRaisesRegex(
                DiagnosticPairError, 'not repository-relative POSIX'
            ):
                verify_diagnostic_pair(self.metadata)


if __name__ == '__main__':
    unittest.main()
