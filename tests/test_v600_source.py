"""v6.0: the engine's source is kept in parts (linux/src), one per section, joined byte for byte into the single file
that is installed, hashed and audited."""
import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")


def test_the_installed_file_is_exactly_the_join_of_the_parts():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "join_source.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    parts = sorted(os.listdir(os.path.join(ROOT, "linux", "src")))
    assert parts[0] == "00-header.py" and parts[-1].endswith("-command-line.py") and len(parts) >= 40
    joined = b"".join(open(os.path.join(ROOT, "linux", "src", n), "rb").read() for n in parts)
    assert joined == open(os.path.join(ROOT, "linux", "cybershield_linux.py"), "rb").read()


def test_no_part_is_too_long_to_review():
    for n in os.listdir(os.path.join(ROOT, "linux", "src")):
        with open(os.path.join(ROOT, "linux", "src", n)) as f:
            assert sum(1 for _ in f) <= 1500, f"{n}: split it with a new section banner"


def test_no_part_ends_with_a_blank_line():
    for n in os.listdir(os.path.join(ROOT, "linux", "src")):
        data = open(os.path.join(ROOT, "linux", "src", n), "rb").read()
        assert data.endswith(b"\n") and not data.endswith(b"\n\n"), f"{n} ends with a blank line (git flags it)"
