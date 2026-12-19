#!/usr/bin/env python3

import argparse
import datetime
import getpass
import json
import os
import platform
import re
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIAGNOSTIC_DIR = ROOT / "diagnostic"

def current_source_commit() -> str:
    try:
        result = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=str(ROOT),
                                capture_output=True, text=True, timeout=5)
        commit = result.stdout.strip()
        if result.returncode != 0 or not re.fullmatch(r"[0-9a-f]{40}", commit):
            return "0000000000000000000000000000000000000000"
        return commit
    except Exception:
        return "0000000000000000000000000000000000000000"

def normalize_path(path: Path) -> str:
    """Converts a path to a repository-relative string with forward slashes."""
    try:
        rel_path = path.relative_to(ROOT)
        return str(rel_path).replace("\\", "/")
    except ValueError:
        # If not relative to ROOT, return just the name or a redacted version
        return path.name

def redact_sensitive_info(data: str) -> str:
    """Removes local machine names, usernames, and home paths from strings."""
    user = getpass.getuser()
    node = platform.node()
    home = str(Path.home())
    
    redacted = data.replace(home, "[HOME]")
    redacted = redacted.replace(user, "[USER]")
    redacted = redacted.replace(node, "[HOSTNAME]")
    
    # Redact potential absolute paths that might have escaped
    if platform.system() == "Windows":
        # Match drive letters like C:\Users\...
        redacted = re.sub(r'[a-zA-Z]:\\[^ "]+', "[ABS_PATH]", redacted)
    
    return redacted

def generate_diagnostic():
    """Generates diagnostic metadata and a dummy encrypted log for testing."""
    DIAGNOSTIC_DIR.mkdir(exist_ok=True)
    
    timestamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    commit_hash = current_source_commit()[:8]
    log_filename = f"build-{commit_hash}-{timestamp}.logd"
    json_filename = f"build-{commit_hash}-{timestamp}.json"
    
    log_path = DIAGNOSTIC_DIR / log_filename
    json_path = DIAGNOSTIC_DIR / json_filename
    
    # Create dummy encrypted log
    log_content = redact_sensitive_info(f"Build started by {getpass.getuser()} on {platform.node()}\nPath: {ROOT}")
    with open(log_path, "w") as f:
        f.write(f"ENCRYPTED_DATA:{hashlib.sha256(log_content.encode()).hexdigest()}")

    metadata = {
        "timestamp": timestamp,
        "commit": current_source_commit(),
        "user": "[REDACTED]",
        "hostname": "[REDACTED]",
        "artifact_path": normalize_path(log_path),
        "build_root_relative": ".",
        "os": platform.system()
    }
    
    with open(json_path, "w") as f:
        json.dump(metadata, f, indent=2)
    
    print(f"Diagnostic generated: {json_path}")
    return json_path, log_path

if __name__ == "__main__":
    generate_diagnostic()
