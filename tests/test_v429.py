"""v4.29: no lines lost when a log rotates; log rotation for CyberShield's own logs; resource use in --doctor."""
import os
import re
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def append(path, *lines):
    with open(path, "a", encoding="utf-8") as f:
        for line in lines:
            f.write(line + "\n")


def test_lines_written_just_before_a_rotation_are_read(tmp_path):
    log = tmp_path / "auth.log"
    append(log, "old 1")
    fol = cs.LogFollower([str(log)], from_end=False)
    assert [l for _, l in fol.poll()] == ["old 1"]
    append(log, "old 2", "old 3 written in the last second")     # after the last poll...
    os.rename(log, tmp_path / "auth.log.1")                    # ...then rotated (rsyslog, auditd, logrotate)
    append(log, "new 1")
    assert [l for _, l in fol.poll()] == ["old 2", "old 3 written in the last second", "new 1"]
    append(log, "new 2")
    assert [l for _, l in fol.poll()] == ["new 2"]


def test_rotation_seen_before_the_new_file_exists(tmp_path):
    log = tmp_path / "behaviour.log"
    append(log, "a")
    fol = cs.LogFollower([str(log)], from_end=True)
    append(log, "b", "c")
    os.rename(log, tmp_path / "behaviour.log.1")
    assert [l for _, l in fol.poll()] == ["b", "c"]            # read from the renamed file at once
    append(log, "d")
    assert [l for _, l in fol.poll()] == ["d"]                 # and nothing read twice


def test_partial_line_completed_in_the_rotated_file(tmp_path):
    log = tmp_path / "fim.log"
    fol = cs.LogFollower([str(log)], from_end=False)
    with open(log, "w", encoding="utf-8") as f:
        f.write("first\nhalf of a li")
    assert [l for _, l in fol.poll()] == ["first"]
    with open(log, "a", encoding="utf-8") as f:
        f.write("ne\n")
    os.rename(log, tmp_path / "fim.log.1")
    append(log, "next")
    assert [l for _, l in fol.poll()] == ["half of a line", "next"]


def test_compressed_or_unrelated_files_are_not_read(tmp_path):
    log = tmp_path / "audit.log"
    append(log, "x")
    fol = cs.LogFollower([str(log)], from_end=True)
    append(tmp_path / "audit.log.2.gz", "not this")
    append(tmp_path / "new", "y")
    os.remove(log)                                             # deleted, not renamed: nothing to finish
    os.rename(tmp_path / "new", log)
    assert [l for _, l in fol.poll()] == ["y"]


@pytest.mark.skipif(not shutil.which("logrotate"), reason="logrotate not installed")
def test_installer_logrotate_config_rotates_and_the_follower_keeps_up(tmp_path):
    script = open(os.path.join(ROOT, "linux", "install-linux.sh"), encoding="utf-8").read()
    conf = re.search(r"cat > /etc/logrotate.d/cybershield <<EOF\n(.*?)\nEOF", script, re.S).group(1)
    assert conf.startswith(cs.LOG_DIR + "/*.log {")
    user, group = (subprocess.run(["id", flag], capture_output=True, text=True).stdout.strip() for flag in ("-un", "-gn"))
    assert "create 0640 root $GROUP" in conf
    conf = conf.replace(cs.LOG_DIR, str(tmp_path / "logs")).replace("create 0640 root $GROUP", f"create 0640 {user} {group}")
    os.makedirs(tmp_path / "logs")
    (tmp_path / "lr.conf").write_text(conf + "\n")
    log = tmp_path / "logs" / "behaviour.log"
    append(log, "before")
    fol = cs.LogFollower([str(log)], from_end=False)
    assert [l for _, l in fol.poll()] == ["before"]
    append(log, "just before rotation")
    r = subprocess.run(["logrotate", "-f", "-s", str(tmp_path / "state"), str(tmp_path / "lr.conf")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "logs" / "behaviour.log.1").exists() and log.exists() and log.stat().st_size == 0
    append(log, "after")
    assert [l for _, l in fol.poll()] == ["just before rotation", "after"]


def test_uninstaller_removes_the_rotation_config():
    assert "/etc/logrotate.d/cybershield" in open(os.path.join(ROOT, "linux", "uninstall-linux.sh"), encoding="utf-8").read()


def test_service_resources_from_proc(tmp_path):
    tck = os.sysconf("SC_CLK_TCK")
    (tmp_path / "4242").mkdir()
    # 300 s of uptime, started at 100 s, 20 s of CPU (utime 15 + stime 5): 10% of one core
    fields = ["S"] + ["0"] * 10 + [str(15 * tck), str(5 * tck)] + ["0"] * 6 + [str(100 * tck)] + ["0"] * 10
    (tmp_path / "4242" / "stat").write_text("4242 (python3 (x)) " + " ".join(fields))
    (tmp_path / "4242" / "status").write_text("Name:\tpython3\nVmRSS:\t   51200 kB\n")
    (tmp_path / "uptime").write_text("300.00 900.00\n")
    cpu, rss, running = cs.service_resources(4242, str(tmp_path))
    assert round(cpu, 1) == 10.0 and rss == 50 * 2**20 and running == 200
    st, name, detail = cs.resources_check(lambda cmd: "4242\n", str(tmp_path))
    assert st == "WARN" and "CPU 10.0%" in detail and "50.0 MiB" in detail
    assert cs.resources_check(lambda cmd: "0\n", str(tmp_path))[0] == "WARN"


def test_audit_rate_and_lost_events(tmp_path, monkeypatch):
    now = 1_796_830_000
    log = tmp_path / "audit.log"
    lines = []
    for i in range(300):                              # 300 events in the last 5 minutes, 100 of them program starts
        t = now - 299 + i
        key = 'key="cs_exec"' if i % 3 == 0 else 'key=(null)'
        lines.append(f"type=SYSCALL msg=audit({t}.100:{1000 + i}): syscall=59 {key}")
        lines.append(f"type=PROCTITLE msg=audit({t}.100:{1000 + i}): proctitle=6C73")
    lines.insert(0, f"type=SYSCALL msg=audit({now - 4000}.1:1): old event")
    log.write_text("\n".join(lines) + "\n")
    rate, execs, span = cs.audit_rate(str(log), now)
    assert span == 299 and round(rate) == 60 and round(execs) == 20
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    st, _, detail = cs.audit_rate_check(lambda cmd: "enabled 1\nlost 0\nbacklog 0\n", str(log), now)
    assert st == "OK" and "60 events/min" in detail and "none lost" in detail
    st, _, detail = cs.audit_rate_check(lambda cmd: "enabled 1\nlost 37\nbacklog 0\n", str(log), now)
    assert st == "WARN" and "dropped 37 events" in detail


def test_log_sizes_and_rotation_checks(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "fim.log").write_bytes(b"x" * 3000)
    (logs / "behaviour.log").write_bytes(b"x" * 5000)
    (logs / "behaviour.log.1").write_bytes(b"x" * 2048)
    os.makedirs(tmp_path / "v")
    (tmp_path / "v" / "a.log").write_bytes(b"x" * 4096)
    cfg = {"vault_log": str(tmp_path / "v" / "a.log")}
    st, _, detail = cs.log_sizes_check(cfg, str(logs))
    assert st == "OK" and "largest behaviour.log 4 KiB" in detail and "rotated copies 2 KiB" in detail
    with open(logs / "behaviour.log", "r+b") as f:
        f.truncate(cs.OWN_LOG_WARN + 1)
    assert cs.log_sizes_check(cfg, str(logs))[0] == "WARN"
    assert cs.logrotate_check(str(tmp_path / "none"))[0] == "WARN"
    (tmp_path / "lr").write_text(cs.LOG_DIR + "/*.log {\n weekly\n}\n")
    assert cs.logrotate_check(str(tmp_path / "lr"))[0] == "OK"


def test_a_freshly_rotated_package_log_is_not_package_activity(tmp_path):
    dpkg = tmp_path / "dpkg.log"
    dpkg.write_text("")                                        # created empty by the rotation, just now
    assert not cs.package_manager_active(logs=(str(dpkg),)) and cs.package_window_left(logs=(str(dpkg),)) == 0
    append(dpkg, "2026-12-09 14:00:00 status installed x:amd64 1.0")
    assert cs.package_manager_active(logs=(str(dpkg),)) and cs.package_window_left(logs=(str(dpkg),)) > 0
