"""CycloneDX SBOM of the Linux installer (v4.12)."""
import glob
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import sbom  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _build(tmp_path):
    subprocess.run(["bash", os.path.join(ROOT, "tools", "build_linux_installer.sh"), str(tmp_path)], check=True, capture_output=True)
    return glob.glob(str(tmp_path / "*.run"))[0]


def test_sbom_lists_every_bundled_file_with_its_hash_and_is_reproducible(tmp_path):
    run = _build(tmp_path)
    doc = sbom.build(run)
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    meta = doc["metadata"]["component"]
    assert meta["version"] == sbom.version() and meta["hashes"][0]["content"] == sbom.sha256(run)
    assert meta["licenses"] == [{"license": {"id": "MIT"}}]
    files = {c["name"]: c["hashes"][0]["content"] for c in doc["components"] if c["type"] == "file"}
    assert set(files) == set(sbom.bundled_files())
    assert all(files[f] == sbom.sha256(os.path.join(ROOT, f)) for f in files)
    assert {c["name"] for c in doc["components"] if c.get("scope") == "required"} == {"python3", "systemd"}
    assert json.dumps(sbom.build(run)) == json.dumps(doc)                       # same input, same SBOM
    refs = {c["bom-ref"] for c in doc["components"]}
    assert set(doc["dependencies"][0]["dependsOn"]) == refs


def test_release_workflow_attests_the_installer_and_sbom():
    text = open(os.path.join(ROOT, ".github", "workflows", "release.yml"), encoding="utf-8").read()
    assert re.search(r"actions/attest@[0-9a-f]{40} # v4\.", text) and "sbom-path:" in text and "id-token: write" in text
    assert "tools/sbom.py" in text and "--check" in text
