#!/usr/bin/env python3
"""CycloneDX 1.6 SBOM for the single-file Linux installer.

Lists what the .run file contains (each bundled file with its SHA-256) and what it needs from the system
(Debian/Ubuntu packages, not bundled), so a reader can check the installer against the release and know its
dependencies. Reproducible: same commit and .run -> same SBOM (time = last commit of a bundled file, as the .run).

Usage: python3 tools/sbom.py dist/cybershield-dfir-linux-<version>.run [-o OUT.cdx.json]
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = "https://github.com/FernandesCyberSec/cybershield-dfir"
# (Debian package, scope, purpose): declared by the installer and README, installed by apt, never bundled
SYSTEM_PACKAGES = (
    ("python3", "required", "runs the engine (3.11 or later)"),
    ("systemd", "required", "runs the detection service"),
    ("python3-tk", "optional", "triage console"),
    ("python3-reportlab", "optional", "PDF forensic reports"),
    ("libnotify-bin", "optional", "desktop notifications (notify-send)"),
    ("ufw", "optional", "IP containment"),
    ("auditd", "optional", "auditd rules cs-lin-017/018/019/021"),
    ("suricata", "optional", "network rules (fast.log)"),
)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def bundled_files():
    text = open(os.path.join(ROOT, "tools", "build_linux_installer.sh"), encoding="utf-8").read()
    m = re.search(r"^FILES=\(([^)]*)\)", text, re.M)
    return m.group(1).split()


def version():
    text = open(os.path.join(ROOT, "linux", "cybershield_linux.py"), encoding="utf-8").read()
    return re.search(r'^__version__ = "([^"]+)"', text, re.M).group(1)


def epoch(files):
    try:
        out = subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%at", "--", *files],
                             capture_output=True, text=True, check=True).stdout.strip()
        return int(out or 0)
    except (OSError, subprocess.CalledProcessError, ValueError):
        return 0


def build(run_path):
    files, ver = bundled_files(), version()
    run_sha = sha256(run_path)
    ts = datetime.fromtimestamp(epoch(files), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    app_ref = f"pkg:github/fernandescybersec/cybershield-dfir@v{ver}"
    components = [{
        "type": "file", "bom-ref": f"file:{f}", "name": f,
        "hashes": [{"alg": "SHA-256", "content": sha256(os.path.join(ROOT, f))}],
    } for f in files]
    components += [{
        "type": "application" if pkg not in ("python3-reportlab", "python3-tk") else "library",
        "bom-ref": f"pkg:deb/debian/{pkg}", "name": pkg, "purl": f"pkg:deb/debian/{pkg}", "scope": scope,
        "description": f"System package, not bundled: {why}",
    } for pkg, scope, why in SYSTEM_PACKAGES]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'{REPO}/sbom/{ver}/{run_sha}')}",
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {"components": [{"type": "application", "name": "tools/sbom.py", "version": ver}]},
            "component": {
                "type": "application", "bom-ref": app_ref, "name": "cybershield-dfir", "version": ver,
                "description": "CyberShield DFIR single-file Linux installer (educational & lab use only)",
                "licenses": [{"license": {"id": "MIT"}}], "purl": app_ref,
                "hashes": [{"alg": "SHA-256", "content": run_sha}],
                "externalReferences": [{"type": "vcs", "url": REPO}],
                "properties": [{"name": "cybershield:artifact", "value": os.path.basename(run_path)}],
            },
            "authors": [{"name": "Joao Fernandes"}],
        },
        "components": components,
        "dependencies": [{"ref": app_ref, "dependsOn": [c["bom-ref"] for c in components]}],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("run")
    ap.add_argument("-o", "--output")
    a = ap.parse_args(argv)
    out = a.output or re.sub(r"\.run$", "", a.run) + ".cdx.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(build(a.run), f, indent=2, sort_keys=False)
        f.write("\n")
    print(f"[OK] wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
