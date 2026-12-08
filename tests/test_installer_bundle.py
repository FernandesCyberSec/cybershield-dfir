"""Single-file Linux installer: built from the repo, reproducible, verifies itself, refuses a tampered payload."""
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from linux import cybershield_linux as cs  # noqa: E402

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="bash/tar/base64 bundle")


def build(out):
    subprocess.run(["bash", os.path.join(ROOT, "tools", "build_linux_installer.sh"), str(out)], check=True, capture_output=True)
    return out / f"cybershield-dfir-linux-{cs.__version__}.run"


@pytest.fixture(scope="module")
def bundle(tmp_path_factory):
    return build(tmp_path_factory.mktemp("dist"))


def run(bundle, *args):
    return subprocess.run(["bash", str(bundle), *args], capture_output=True, text=True)


def test_bundle_checks_itself_and_lists_its_files(bundle):
    r = run(bundle, "--check")
    assert r.returncode == 0, r.stderr
    for f in ("linux/cybershield_linux.py", "linux/install-linux.sh", "linux/uninstall-linux.sh",
              "rules/sigma_rules.json", "integrations/attack/cybershield_layer.json", "LICENSE", "NOTICE"):
        assert f in r.stdout
    assert (bundle.parent / (bundle.name + ".sha256")).read_text().split()[1] == bundle.name


def test_extracted_files_match_the_repository(bundle, tmp_path):
    assert run(bundle, "--extract", str(tmp_path)).returncode == 0
    for f in ("linux/cybershield_linux.py", "rules/sigma_rules.json", "integrations/attack/cybershield_layer.json"):
        assert (tmp_path / f).read_bytes() == open(os.path.join(ROOT, f), "rb").read()
    assert os.access(tmp_path / "linux" / "install-linux.sh", os.X_OK)


def test_tampered_payload_is_refused(bundle, tmp_path):
    lines = bundle.read_text().splitlines(keepends=True)
    i = lines.index("__CYBERSHIELD_PAYLOAD__\n") + 3
    lines[i] = ("B" if lines[i][0] != "B" else "C") + lines[i][1:]
    bad = tmp_path / "bad.run"
    bad.write_text("".join(lines))
    r = run(bad, "--check")
    assert r.returncode == 1 and "damaged or were modified" in r.stderr
    assert run(bad, "--extract", str(tmp_path / "x")).returncode == 1


def test_build_is_reproducible(bundle, tmp_path):
    assert build(tmp_path).read_bytes() == bundle.read_bytes()


def test_help_and_installer_help_need_no_root(bundle):
    assert "--uninstall" in run(bundle, "--help").stdout
    assert "--auto-open" in run(bundle, "--installer-help").stdout


def test_build_does_not_depend_on_the_umask(tmp_path):
    """v4.12.2: a user with umask 002 (Mint) built a different .run than root (umask 022)."""
    import subprocess
    out = {}
    for mask in ("002", "022", "077"):
        d = tmp_path / mask
        subprocess.run(["bash", "-c", f"umask {mask}; bash tools/build_linux_installer.sh {d}"], check=True,
                       capture_output=True, cwd=os.path.join(os.path.dirname(__file__), ".."))
        out[mask] = open(next(d.glob("*.run.sha256"))).read().split()[0]
    assert len(set(out.values())) == 1, out
