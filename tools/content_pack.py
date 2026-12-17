#!/usr/bin/env python3
"""Builds a CyberShield content pack: the program's content (detection rules, playbooks, Academy, glossary, references)
without any code, as a reproducible tar.gz with a manifest of SHA-256 digests. Sign it with the content key:
  openssl pkeyutl -sign -rawin -inkey ~/.cybershield-keys/content-signing.key -in PACK -out PACK.sig
Usage: tools/content_pack.py OUTDIR   (prints the pack's path)"""
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
# path in the repository -> name installed in /etc/cybershield
CONTENT_FILES = {
    "rules/sigma_rules.json": "sigma_rules.json",
    "rules/references.json": "references.json",
    "rules/learn/linux.json": "learn.json",
    "rules/learn/glossary.json": "glossary.json",
    "rules/learn/playbooks.json": "playbooks.json",
    "rules/learn/academy.json": "academy.json",
    "rules/learn/cases.json": "cases.json",
    "rules/learn/controls.json": "controls.json",
    "rules/learn/explanations.json": "explanations.json",
    "rules/learn/citations.json": "citations.json",
    "rules/learn/host.json": "host.json",
    "rules/content.json": "content.json",
}


def build(outdir, root=ROOT):
    meta = json.load(open(os.path.join(root, "rules", "content.json"), encoding="utf-8"))
    files, blobs = {}, {}
    for src, name in CONTENT_FILES.items():
        data = open(os.path.join(root, src), "rb").read()
        blobs[name], files[name] = data, hashlib.sha256(data).hexdigest()
    manifest = {"format": 1, "content_version": meta["content_version"], "engine_min": meta["engine_min"], "files": files}
    blobs["manifest.json"] = (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode()
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for name in sorted(blobs):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mtime, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = len(blobs[name]), 0, 0o644, 0, 0, "root", "root"
            tf.addfile(ti, io.BytesIO(blobs[name]))
    os.makedirs(outdir, exist_ok=True)
    path = os.path.join(outdir, f"cybershield-content-{meta['content_version']}.tar.gz")
    with open(path, "wb") as f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0, compresslevel=9) as gz:
            gz.write(raw.getvalue())
    return path


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):      # '--help' or '--check' is not an output folder
        sys.exit(__doc__)
    print(build(sys.argv[1]))
