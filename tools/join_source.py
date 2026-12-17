#!/usr/bin/env python3
"""The engine's source is kept in parts (linux/src/NN-section.py), one per section of the program, so each can be read
and reviewed on its own; the build joins them, byte for byte and in name order, into linux/cybershield_linux.py, the
single file that is installed, hashed and audited.

  python3 tools/join_source.py           join the parts into linux/cybershield_linux.py
  python3 tools/join_source.py --check   exit 1 if the joined file differs from the parts (CI)
  python3 tools/join_source.py --split   rewrite the parts from linux/cybershield_linux.py (its section banners)

The parts are fragments of one program, not importable modules: names defined in one are used in others, exactly as in
the single file."""
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SRC = os.path.join(ROOT, "linux", "src")
OUT = os.path.join(ROOT, "linux", "cybershield_linux.py")
BANNER = re.compile(r"^# -{20,} (.+)$")


def parts():
    return sorted(n for n in os.listdir(SRC) if re.match(r"^\d{2}-[a-z0-9-]+\.py$", n)) if os.path.isdir(SRC) else []


def joined():
    out = b""
    for n in parts():
        with open(os.path.join(SRC, n), "rb") as f:
            out += f.read()
    return out


def slug(title):
    title = re.sub(r"\(v[\d.]+[^)]*\)", "", title)
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:40].rstrip("-") or "section"


def split():
    with open(OUT, "rb") as f:
        lines = f.read().split(b"\n")
    cuts, names = [0], ["header"]
    for i, line in enumerate(lines):
        m = BANNER.match(line.decode("utf-8", "replace"))
        if m and i:
            j = i
            while j > cuts[-1] + 1 and not lines[j - 1].strip():
                j -= 1                       # blank lines before a banner open the next part: no part ends blank
            cuts.append(j)
            names.append(slug(m.group(1)))
    cuts.append(len(lines))
    os.makedirs(SRC, exist_ok=True)
    for n in parts():
        os.remove(os.path.join(SRC, n))
    for k, (a, b) in enumerate(zip(cuts, cuts[1:])):
        chunk = b"\n".join(lines[a:b]) + (b"\n" if b < len(lines) else b"")
        with open(os.path.join(SRC, f"{k:02d}-{names[k]}.py"), "wb") as f:
            f.write(chunk)
    assert joined() == open(OUT, "rb").read(), "split is not lossless"
    return len(cuts) - 1


def main(argv):
    if "--split" in argv:
        print(f"[OK] {split()} part(s) written to linux/src from linux/cybershield_linux.py (lossless)")
        return 0
    data = joined()
    if not data:
        print("[ERROR] no parts in linux/src", file=sys.stderr)
        return 1
    if "--check" in argv:
        with open(OUT, "rb") as f:
            same = f.read() == data
        print("[OK] linux/cybershield_linux.py is the join of linux/src" if same else
              "[ERROR] linux/cybershield_linux.py differs from linux/src: run python3 tools/join_source.py",
              file=sys.stdout if same else sys.stderr)
        return 0 if same else 1
    with open(OUT, "wb") as f:
        f.write(data)
    print(f"[OK] linux/cybershield_linux.py joined from {len(parts())} part(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
