"""v6.0: memory images with AVML (Microsoft, MIT). The binary is kept only with the pinned SHA-256; the image goes to
another disk, becomes exhibits of a case, and is hashed, timestamped and sealed the moment it ends (RFC 3227 §3.1;
NIST SP 800-86 §3.1.2)."""
import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

FAKE = b"\x7fELF fake avml"


class R:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def pinned(monkeypatch, tmp_path):
    avml = tmp_path / "avml"
    avml.write_bytes(FAKE)
    monkeypatch.setattr(cs, "AVML_SHA256", hashlib.sha256(FAKE).hexdigest())
    return str(avml)


def runner(own="nvme0n1", dest_disk="sda", rc=0):
    def run(cmd, **k):
        if cmd[0] == "findmnt":
            return R(out="/dev/sda1 ext4" if "usb" in cmd[-1] else "/dev/nvme0n1p2 ext4")
        if cmd[0] == "lsblk":
            return R(out="sda1\nsda" if cmd[-1] == "/dev/sda1" else f"nvme0n1p2\n{own}")
        if cmd[0] == "chattr":
            return R()
        return R(out="")
    return run


class P:
    """A fake AVML: writes the image over two polls."""
    def __init__(self, cmd, rc=0, stop=False, **k):
        import io
        self.cmd, self.rc, self.stop, self.polls, self.returncode = cmd, rc, stop, 0, None
        self.stderr = io.StringIO("" if rc == 0 else "unable to create memory snapshot\n")

    def poll(self):
        self.polls += 1
        if self.stop and self.polls == 2:
            raise KeyboardInterrupt
        if self.polls >= 2:
            if self.rc == 0:
                open(self.cmd[-1], "wb").write(b"EMiL" + b"\0" * 4096)
            self.returncode = self.rc
        return self.returncode

    def terminate(self):
        self.returncode = -15

    def wait(self, timeout=None):
        return self.returncode


def popen(rc=0, stop=False):
    return lambda cmd, **k: P(cmd, rc=rc, stop=stop)


def setup(tmp_path, monkeypatch):
    avml = pinned(monkeypatch, tmp_path)
    usb = tmp_path / "usb"
    usb.mkdir()
    mem = tmp_path / "meminfo"
    mem.write_text("MemTotal:        1024 kB\n")
    monkeypatch.setattr(cs, "run_safe", lambda cmd, *a, **k: "Linux oem 7.0.0 x86_64\n")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(cs.time, "sleep", lambda s: None)
    cfg = {"vault_log": str(tmp_path / "vault" / "audit.log")}
    return cfg, avml, str(usb), str(mem)


def test_image_is_a_sealed_case_on_another_disk(tmp_path, monkeypatch):
    cfg, avml, usb, mem = setup(tmp_path, monkeypatch)
    shown = []
    ok, out = cs.memory_image(cfg, usb, runner=runner(), avml=avml, lockdown="integrity", meminfo=mem, popen=popen(), show=shown.append)
    assert ok, out
    assert any("GiB written" in t for t in shown) and "Ctrl+C stops it" in shown[0]
    case = [d for d in os.listdir(usb) if d.startswith("CASE-memory-")][0]
    master = os.path.join(usb, case, "01_IMMUTABLE_MASTER")
    files = sorted(os.listdir(master))
    assert {"memory.lime.compressed", "memory_kernel.txt", "memory_cmdline.txt", "memory_lockdown.txt",
            "ACQUISITION.log", "ACQUISITION.sha256"} <= set(files)
    sums = open(os.path.join(master, "ACQUISITION.sha256")).read()
    assert cs.sha256_file(os.path.join(master, "memory.lime.compressed")) + "  memory.lime.compressed" in sums
    assert open(os.path.join(master, "memory_lockdown.txt")).read() == "integrity\n"
    assert f"Acquisition sealed: {case} SHA256:" in open(cfg["vault_log"]).read() and cs.check_vault(cfg)[0] == 0
    assert all(os.stat(os.path.join(master, f)).st_mode & 0o777 == 0o444 for f in files)
    assert "convert" in open(os.path.join(usb, case, "README.txt")).read()


def test_refuses_the_computers_own_disk_unless_allowed(tmp_path, monkeypatch):
    cfg, avml, usb, mem = setup(tmp_path, monkeypatch)
    same = runner(own="sda")
    ok, out = cs.memory_image(cfg, usb, runner=same, avml=avml, lockdown="none", meminfo=mem)
    assert not ok and "computer's own disk" in out[0] and not os.listdir(usb)
    ok, _ = cs.memory_image(cfg, usb, allow_same_disk=True, runner=same, avml=avml, lockdown="none", meminfo=mem,
                            popen=popen(), show=lambda t: None)
    assert ok


def test_refusals_before_anything_is_written(tmp_path, monkeypatch):
    cfg, avml, usb, mem = setup(tmp_path, monkeypatch)
    ok, out = cs.memory_image(cfg, usb, runner=runner(), avml=avml, lockdown="confidentiality", meminfo=mem)
    assert not ok and "confidentiality" in out[0]
    open(mem, "w").write("MemTotal:        99999999999 kB\n")
    ok, out = cs.memory_image(cfg, usb, runner=runner(), avml=avml, lockdown="none", meminfo=mem)
    assert not ok and "GiB free" in out[0]
    open(avml, "ab").write(b"tampered")
    ok, out = cs.memory_image(cfg, usb, runner=runner(), avml=avml, lockdown="none", meminfo=mem)
    assert not ok and "pinned SHA-256" in out[0] and not os.listdir(usb)


def test_a_failed_read_is_reported(tmp_path, monkeypatch):
    cfg, avml, usb, mem = setup(tmp_path, monkeypatch)
    ok, out = cs.memory_image(cfg, usb, runner=runner(), avml=avml, lockdown="none", meminfo=mem, popen=popen(rc=1),
                              show=lambda t: None)
    assert not ok and "unable to create memory snapshot" in out[0]


def test_ctrl_c_stops_cleanly_and_marks_the_case(tmp_path, monkeypatch):
    cfg, avml, usb, mem = setup(tmp_path, monkeypatch)
    ok, out = cs.memory_image(cfg, usb, runner=runner(), avml=avml, lockdown="none", meminfo=mem, popen=popen(stop=True),
                              show=lambda t: None)
    assert not ok and "Ctrl+C" in out[0]
    case = [d for d in os.listdir(usb) if d.startswith("CASE-memory-")][0]
    assert "not hashed or sealed" in open(os.path.join(usb, case, "INCOMPLETE.txt")).read()
    assert f"Acquisition incomplete: {case}" in open(cfg["vault_log"]).read()


def test_install_keeps_only_the_pinned_binary(tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "AVML_SHA256", hashlib.sha256(FAKE).hexdigest())
    dest = str(tmp_path / "lib" / "avml")
    ok, msg = cs.install_avml(fetch=lambda u: b"something else", path=dest)
    assert not ok and "MISMATCH" in msg and not os.path.exists(dest)
    ok, msg = cs.install_avml(fetch=lambda u: FAKE, path=dest)
    assert ok and os.stat(dest).st_mode & 0o777 == 0o755
    ok, msg = cs.install_avml(fetch=lambda u: 1 / 0, path=dest)
    assert ok and "already installed" in msg
    assert cs.AVML_URL.startswith("https://github.com/microsoft/avml/releases/download/v")


def test_lockdown_and_doctor_line(tmp_path, monkeypatch):
    f = tmp_path / "lockdown"
    f.write_text("none [integrity] confidentiality\n")
    assert cs.kernel_lockdown(str(f)) == "integrity" and cs.kernel_lockdown(str(tmp_path / "x")) == ""
    assert "optional" in cs.memory_check(path=str(tmp_path / "absent"))[2]
    avml = pinned(monkeypatch, tmp_path)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cs.memory_check(path=avml, lockdown="integrity")[0] == "OK"
    assert "cannot be read" in cs.memory_check(path=avml, lockdown="confidentiality")[2]
    open(avml, "ab").write(b"x")
    assert cs.memory_check(path=avml, lockdown="none")[0] == "FAIL"


def test_hash_in_one_pass_with_progress(tmp_path, monkeypatch):
    p = tmp_path / "img"
    p.write_bytes(b"x" * (3 << 20))
    shown = []
    clock = iter(range(0, 1000, 10))
    monkeypatch.setattr(cs.time, "monotonic", lambda: next(clock))
    d = cs.digests_with_progress(str(p), ("sha256", "md5"), show=shown.append, interval=5)
    assert d["sha256"] == cs.sha256_file(str(p)) and d["md5"] == cs.file_digest(str(p), "md5")
