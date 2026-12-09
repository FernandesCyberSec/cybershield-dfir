"""SHA256SUMS.txt matches every file it lists and lists exactly the tracked code files (the same checks as CI, so a
stale checksum file is caught before a release, not after the push)."""
import hashlib
import os
import subprocess

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DIRS = ("linux", "windows", "rules", "tests", "tools", "emulation", "integrations")


def _sums():
    with open(os.path.join(ROOT, "SHA256SUMS.txt"), encoding="utf-8") as f:
        return [(line[:64], line[66:].rstrip("\n")) for line in f if line.strip()]


def test_every_listed_file_matches():
    bad = []
    for digest, rel in _sums():
        with open(os.path.join(ROOT, rel), "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() != digest:
                bad.append(rel)
    assert bad == [], f"run tools/update_checksums.sh: {bad}"


def test_lists_exactly_the_tracked_code_files():
    try:
        out = subprocess.run(["git", "-C", ROOT, "ls-files", "--", *DIRS], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return                                         # not a git checkout (an extracted installer): nothing to compare
    tracked = sorted(out.split(), key=lambda s: s.encode())
    assert [rel for _, rel in _sums()] == tracked
