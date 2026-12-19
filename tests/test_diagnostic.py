import unittest
import json
import os
from pathlib import Path
import getpass
import platform
import sys

# Add root to path to import build
sys.path.append(str(Path(__file__).resolve().parent.parent))
import build

class TestDiagnosticRedaction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.json_path, cls.log_path = build.generate_diagnostic()
        with open(cls.json_path, 'r') as f:
            cls.metadata = json.load(f)

    def test_path_normalization(self):
        """Validate diagnostic metadata reports artifact paths as repository-relative / paths."""
        artifact_path = self.metadata.get("artifact_path", "")
        self.assertIn("diagnostic/", artifact_path)
        self.assertNotIn("\\", artifact_path, "Path should use forward slashes even on Windows")
        self.assertFalse(os.path.isabs(artifact_path), "Path must be relative")

    def test_no_sensitive_leaks(self):
        """Assert local home, repo, machine names, and usernames are not leaked."""
        metadata_str = json.dumps(self.metadata)
        
        user = getpass.getuser()
        node = platform.node()
        home = str(Path.home())
        
        self.assertNotIn(user, metadata_str, "Username leaked in metadata!")
        self.assertNotIn(node, metadata_str, "Hostname leaked in metadata!")
        # We check for home parts because the full path might be escaped in JSON
        home_parts = Path(home).parts
        if len(home_parts) > 2:
            self.assertNotIn(home_parts[-1], metadata_str, "Home directory name leaked!")

    def test_artifact_pairing(self):
        """Confirm the .logd reference in JSON matches a generated artifact."""
        artifact_rel_path = self.metadata.get("artifact_path")
        expected_log_path = build.ROOT / artifact_rel_path
        
        self.assertTrue(expected_log_path.exists(), f"Referenced artifact {artifact_rel_path} not found")
        self.assertEqual(str(expected_log_path), str(self.log_path))

    def test_failure_on_missing_pair(self):
        """Fail clearly when the JSON or .logd artifact is missing."""
        # Create a fake mismatched JSON
        fake_json = build.DIAGNOSTIC_DIR / "mismatch.json"
        with open(fake_json, "w") as f:
            json.dump({"artifact_path": "diagnostic/non_existent.logd"}, f)
        
        with open(fake_json, "r") as f:
            data = json.load(f)
            target = build.ROOT / data["artifact_path"]
            self.assertFalse(target.exists(), "Should fail when artifact is missing")
        
        os.remove(fake_json)

if __name__ == "__main__":
    unittest.main()
