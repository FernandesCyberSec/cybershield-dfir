"""v5.7.0: the black box. Every line the service reads is copied outside /var/log, append-only, with hourly
checkpoints in the chained vault. Scripts that wipe /var/log miss it; a cut or an edit shows; root who looks for it
can still remove it, which only logs sent off the computer prevent (NIST SP 800-92; ATT&CK T1070.002)."""
import gzip
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

DAY = 1797500000.0           # 2026-12-17


def cfg_for(tmp_path, mirror=""):
    return {"vault_log": str(tmp_path / "vault" / "audit.log"), "net_log_dir": mirror, "min_cvss": 0.0}


def box(tmp_path, **kw):
    calls = []
    run = lambda c, **k: calls.append(c) or type("R", (), {"returncode": 0})()  # noqa: E731
    b = cs.BlackBox(cfg_for(tmp_path, **kw), now=DAY, runner=run, health_log=str(tmp_path / "health.log"))
    return b, calls


def test_lines_are_copied_append_only_and_checkpointed(tmp_path):
    b, calls = box(tmp_path)
    b.write("/var/log/auth.log", "Dec 17 sshd[1]: Accepted password for root from 203.0.113.9", now=DAY)
    b.write("/var/log/syslog", "Dec 17 cron[2]: (root) CMD (x)", now=DAY)
    assert ["chattr", "+a", b.path] in calls and oct(os.stat(b.path).st_mode & 0o777) == "0o600"
    assert open(b.path).read().splitlines()[0].startswith("/var/log/auth.log\tDec 17 sshd[1]")
    b.checkpoint()
    ok, out = cs.blackbox_verify(cfg_for(tmp_path))
    assert ok and "2 lines up to the last checkpoint match the vault" in out[0]
    assert cs.check_vault(cfg_for(tmp_path))[0] == 0


def test_an_edit_inside_the_copy_is_caught(tmp_path):
    b, _ = box(tmp_path)
    b.write("/var/log/auth.log", "Accepted password for root from 203.0.113.9", now=DAY)
    b.checkpoint()
    text = open(b.path).read().replace("203.0.113.9", "10.0.0.1   ")
    with open(b.path, "w") as f:
        f.write(text)
    ok, out = cs.blackbox_verify(cfg_for(tmp_path))
    assert not ok and "[TAMPER]" in out[0]


def test_a_cut_or_removed_copy_raises_the_self_protection_rule_and_carries_on(tmp_path):
    b, _ = box(tmp_path)
    b.write("/var/log/auth.log", "line one", now=DAY)
    old = b.path
    with open(old, "w"):
        pass                                                      # truncated, as a wiping script would
    b.tick(now=DAY)
    health = open(tmp_path / "health.log").read()
    assert "LAYER_FAIL" in health and "Black box" in health and "cut from" in health
    assert b.path != old and b.path.endswith(".1.log")
    rules = cs.load_sigma_rules("linux", [os.path.join(os.path.dirname(__file__), "..", "rules/sigma_rules.json")])
    hits = cs.evaluate_sigma_alerts(health.splitlines()[-1], rules, cs.HEALTH_LOG)
    assert [a["id"] for a in hits] == ["cs-lin-040"] and "cs-lin-040" in cs.SELF_PROTECTION_RULES


def test_a_new_day_compresses_yesterday_and_drops_the_oldest(tmp_path):
    b, calls = box(tmp_path)
    b.write("/var/log/syslog", "day one", now=DAY)
    old = os.path.join(b.dir, "blackbox-2026-10-01.log")
    open(old, "w").write("ancient\n")
    b.write("/var/log/syslog", "day two", now=DAY + 86400)
    assert "blackbox-2026-10-01.log" in os.listdir(b.dir)          # the sandboxed service leaves it to the root task
    calls.clear()
    done = cs.blackbox_seal(cfg_for(tmp_path), now=DAY + 86400, runner=b.runner)
    assert done == {"sealed": 1, "compressed": 1, "removed": 1, "failed": 0}
    assert ["chattr", "+a", b.path] in calls and ["chattr", "-a", os.path.join(b.dir, "blackbox-2026-12-17.log")] in calls
    names = sorted(os.listdir(b.dir))
    assert "blackbox-2026-10-01.log" not in names
    gz = [n for n in names if n.endswith(".gz")]
    assert gz and gzip.open(os.path.join(b.dir, gz[0]), "rt").read().endswith("day one\n")
    ok, out = cs.blackbox_verify(cfg_for(tmp_path))
    assert ok and any(".gz" in l and "[OK]" in l for l in out)


def test_a_restart_continues_the_running_hash(tmp_path):
    b, _ = box(tmp_path)
    b.write("/var/log/syslog", "before restart", now=DAY)
    b.f.close()
    b2, _ = box(tmp_path)
    b2.write("/var/log/syslog", "after restart", now=DAY)
    b2.checkpoint()
    ok, out = cs.blackbox_verify(cfg_for(tmp_path))
    assert ok and "2 lines" in out[0]


def test_the_mirror_gets_a_copy_when_mounted(tmp_path):
    mirror = tmp_path / "mirror"
    mirror.mkdir()
    b, _ = box(tmp_path, mirror=str(mirror))
    b.write("/var/log/auth.log", "a line", now=DAY)
    copies = [os.path.join(r, n) for r, _, ns in os.walk(mirror) for n in ns]
    assert copies and open(copies[0]).read() == "/var/log/auth.log\ta line\n"


def test_doctor_line(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    b, _ = box(tmp_path)
    b.write("/var/log/syslog", "x", now=time.time())
    st, name, detail = cs.blackbox_check(cfg_for(tmp_path), runner=lambda c: f"-----a--------------- {b.path}\n")
    assert st == "OK" and "append-only" in detail and "--blackbox-verify" in detail
    st, _, detail = cs.blackbox_check(cfg_for(tmp_path), runner=lambda c: f"--------------------- {b.path}\n")
    assert st == "WARN" and "NOT append-only" in detail


def test_append_only_is_set_by_a_root_task_not_by_the_sandboxed_service():
    root = os.path.join(os.path.dirname(__file__), "..")
    inst = open(os.path.join(root, "linux/install-linux.sh")).read()
    unin = open(os.path.join(root, "linux/uninstall-linux.sh")).read()
    assert "CAP_LINUX_IMMUTABLE" not in inst.split("CapabilityBoundingSet=")[0][-200:]
    assert 'CAPS="CAP_DAC_READ_SEARCH"' in inst and "CAPS=\"$CAPS CAP_LINUX_IMMUTABLE" not in inst
    assert "ExecStart=/usr/local/bin/cybershield --blackbox-seal" in inst and "OnUnitActiveSec=5min" in inst
    assert "systemctl enable --now cybershield-blackbox.timer" in inst and "cybershield-blackbox.timer" in unin
    assert "/etc/systemd/system/cybershield-blackbox.timer" in cs.CYBERSHIELD_UNITS


def test_offline_copy_leaves_the_key_behind_and_is_sealed(tmp_path):
    b, _ = box(tmp_path)
    b.write("/var/log/auth.log", "Accepted password for mint", now=DAY)
    b.checkpoint()
    cfg = cfg_for(tmp_path)
    key = cs.vault_paths(cfg)["key"]
    open(key, "wb").write(b"secret-key")
    disk = tmp_path / "usb"
    disk.mkdir()
    def run(c):
        if c[0] == "findmnt":
            return "/dev/sda1 exfat" if c[-1].endswith("usb") else "/dev/nvme0n1p2 ext4"
        return "sda1\nsda" if c[-1] == "/dev/sda1" else "nvme0n1p2\nnvme0n1"
    ok, out = cs.offline_copy(cfg, str(disk), now=DAY, runner=run)
    assert ok and any("exfat" in l for l in out) and not any("same physical disk" in l for l in out)
    copied = [os.path.relpath(os.path.join(r, n), disk) for r, _, ns in os.walk(disk) for n in ns]
    assert not any(".vault.key" in c for c in copied) and any("blackbox-2026-12-17.log" in c for c in copied)
    base = os.path.dirname([os.path.join(disk, c) for c in copied if c.endswith("SHA256SUMS")][0])
    import subprocess
    assert subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=base).returncode == 0
    assert "Offline copy" in open(cs.vault_paths(cfg)["log"]).read() and cs.check_vault(cfg)[0] == 0
    ok, out = cs.offline_copy(cfg, str(tmp_path / "absent"), now=DAY, runner=lambda c: "")
    assert not ok and "plugged in" in out[0]


def test_offline_copy_warns_on_the_same_disk(tmp_path):
    cfg = cfg_for(tmp_path)
    os.makedirs(cs.vault_paths(cfg)["dir"])
    run = lambda c: "/dev/nvme0n1p3 ext4" if c[0] == "findmnt" else "nvme0n1p3\nnvme0n1"  # noqa: E731
    ok, out = cs.offline_copy(cfg, str(tmp_path), now=DAY, runner=run)
    assert ok and "same physical disk" in out[0]


def test_offline_copy_on_a_read_only_disk_says_so(tmp_path, monkeypatch):
    import errno
    cfg = cfg_for(tmp_path)
    os.makedirs(cs.vault_paths(cfg)["dir"])

    def ro(*a, **k):
        raise OSError(errno.EROFS, "Read-only file system")
    monkeypatch.setattr(cs.os, "makedirs", ro)
    ok, out = cs.offline_copy(cfg, str(tmp_path), now=DAY, runner=lambda c: "")
    assert not ok and "read-only" in out[-1] and "Fast Startup" in out[-1]
