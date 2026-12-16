"""v5.6.8: who really wrote a log line. journald records fields the sender cannot set (_EXE, _COMM, _UID, _TRANSPORT);
a line that claims a system program it did not come from raises cs-lin-043, and auth.log / syslog alerts say whether
journald confirms their origin. The alerts still come from the files."""
import json
import os
import shutil
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
RULES = cs.load_sigma_rules("linux", [os.path.join(ROOT, "rules/sigma_rules.json")])


def entry(ident, msg="m", exe=None, comm=None, uid="0", transport="syslog", pid="812"):
    e = {"SYSLOG_IDENTIFIER": ident, "MESSAGE": msg, "_UID": uid, "_TRANSPORT": transport, "_PID": pid}
    if exe:
        e["_EXE"] = exe
    if comm:
        e["_COMM"] = comm
    return e


# ---- the verdicts -----------------------------------------------------------------------------------------------------
def test_genuine_senders_are_verified():
    assert cs.log_origin(entry("sshd", exe="/usr/sbin/sshd", comm="sshd"))[0] == "verified"
    assert cs.log_origin(entry("sshd", exe="/usr/lib/openssh/sshd-session", comm="sshd-session"))[0] == "verified"
    assert cs.log_origin(entry("sudo", exe="/usr/bin/sudo", uid="1000"))[0] == "verified"
    assert cs.log_origin(entry("kernel", transport="kernel"))[0] == "verified"


def test_another_program_is_spoofing():
    v, why = cs.log_origin(entry("sudo", exe="/usr/bin/python3.12", comm="python3"))
    assert v == "spoofed" and "/usr/bin/python3.12" in why
    v, why = cs.log_origin(entry("kernel", exe="/usr/bin/logger", transport="syslog"))
    assert v == "spoofed" and "arrived as 'syslog'" in why


def test_logger_that_already_exited_is_caught_by_its_process_name():
    """Seen on a real journald: logger exits before journald reads its executable; _COMM is still 'logger'."""
    v, why = cs.log_origin(entry("sshd", comm="logger", uid="0"))
    assert v == "spoofed" and "'logger'" in why and "already exited" in why
    assert cs.log_origin(entry("sshd", comm="logger", uid="1000"))[0] == "spoofed"


def test_without_exe_and_comm_a_non_root_sender_of_a_root_only_program_is_spoofing():
    assert cs.log_origin(entry("systemd-logind", uid="1000"))[0] == "spoofed"
    assert cs.log_origin(entry("sudo", uid="1000"))[0] == "unverified"      # sudo starts as the user
    assert cs.log_origin(entry("sshd", uid="0"))[0] == "unverified"


def test_programs_not_checked_and_kernel_transport():
    assert cs.log_origin(entry("firefox", exe="/usr/lib/firefox/firefox")) == (None, "")
    assert cs.log_origin(entry("sshd", transport="audit"))[0] is None


def test_binary_safe_fields():
    assert cs._jstr([104, 105]) == "hi" and cs._jstr(None) == "" and cs._jstr(5) == "5"
    v, _ = cs.log_origin({"SYSLOG_IDENTIFIER": [115, 117], "_EXE": "/usr/bin/su", "_TRANSPORT": "syslog"})
    assert v == "verified"


def test_spoof_line_raises_cs_lin_043_and_names_the_real_sender():
    e = entry("sshd", "Failed password for root from 203.0.113.9 port 22 ssh2", comm="logger", uid="1000")
    line = cs.log_spoof_line(e, cs.log_origin(e)[1], host="oem")
    assert 'claimed="sshd"' in line and 'comm="logger"' in line and "uid=1000" in line
    hits = cs.evaluate_sigma_alerts(line, RULES, cs.BEHAVIOUR_LOG)
    assert [h["id"] for h in hits] == ["cs-lin-043"]
    rule = next(r for r in RULES if r["id"] == "cs-lin-043")
    assert rule["mitre"].startswith("T1036") and rule["tactic"].startswith("TA0005")


# ---- the watcher ------------------------------------------------------------------------------------------------------
class FakeProc:
    def __init__(self):
        r, self.w = os.pipe()
        self.stdout = os.fdopen(r, "rb", buffering=0)
        self.alive = True

    def poll(self):
        return None if self.alive else 1

    def terminate(self):
        self.alive = False

    def send(self, data):
        os.write(self.w, data)


def test_watcher_reads_without_blocking_handles_partial_lines_and_confirms_file_lines():
    procs = []

    def popen(cmd, **k):
        procs.append(FakeProc())
        return procs[-1]
    jw = cs.JournalWatch(popen=popen)
    assert jw.poll() == [] and jw.state == "on"                 # nothing written yet: returns at once
    forged = json.dumps(entry("sshd", "Accepted password for root from 203.0.113.9 port 22 ssh2", comm="logger",
                              uid="0", pid="999")).encode()
    genuine = json.dumps(dict(entry("sudo", "pam_unix(sudo:session): session opened for user root", exe="/usr/bin/sudo"),
                              SYSLOG_PID="4410")).encode()
    procs[0].send(forged[:40])                                   # half a line
    assert jw.poll() == []
    procs[0].send(forged[40:] + b"\n" + genuine + b"\nnot json\n")
    spoofs = jw.poll()
    assert len(spoofs) == 1 and "LOG_SPOOF" in spoofs[0]
    bad = "2026-12-16T10:00:01.000000+00:00 oem sshd[999]: Accepted password for root from 203.0.113.9 port 22 ssh2"
    good = "Dec 16 10:00:02 oem sudo: pam_unix(sudo:session): session opened for user root"
    assert jw.origin_of(bad).startswith("NOT GENUINE (journald)")
    assert jw.origin_of(good).startswith("verified by journald: /usr/bin/sudo")
    assert jw.origin_of("Dec 16 10:00:03 oem sshd[5]: something not seen") == \
        "not confirmed: journald has no matching entry yet"
    assert jw.origin_of("Dec 16 10:00:03 oem firefox[5]: hello") is None
    procs[0].alive = False                                       # journalctl died: restarted, not before a minute
    jw.started -= 61
    jw.poll()
    assert len(procs) == 2
    jw.stop()
    assert not procs[1].alive


def test_watcher_without_journalctl_stays_off():
    def popen(cmd, **k):
        raise FileNotFoundError("journalctl")
    jw = cs.JournalWatch(popen=popen)
    assert jw.poll() == [] and jw.state == "unavailable"
    assert jw.origin_of("Dec 16 10:00:03 oem sshd[5]: x") is None


def test_memory_is_bounded(monkeypatch):
    monkeypatch.setattr(cs, "ORIGIN_MEMORY", 10)
    p = FakeProc()
    jw = cs.JournalWatch(popen=lambda cmd, **k: p)
    jw.poll()
    p.send(b"".join(json.dumps(entry("su", f"m{i}", exe="/usr/bin/su")).encode() + b"\n" for i in range(50)))
    jw.poll()
    assert len(jw.origins) <= 10


# ---- summary, doctor, the alert and the assistant ----------------------------------------------------------------------
def test_origin_summary_counts_and_examples():
    lines = "\n".join(json.dumps(e) for e in [entry("sshd", "a", exe="/usr/sbin/sshd"), entry("sshd", "b", comm="logger"),
                                              entry("kernel", "k", transport="kernel"), entry("firefox", "f")])
    rows, notes = cs.journal_origin_summary(24, runner=lambda cmd: lines + "\nnot json")
    assert rows["sshd"] == {"verified": 1, "spoofed": 1, "unverified": 0} and rows["kernel"]["verified"] == 1
    assert "firefox" not in rows and notes[0] == "4 journal entries read (last 24 h)"
    text = cs.journal_origin_text(rows, notes)
    assert "FORGED" in text and "sshd: claims 'sshd'" in text
    _, empty = cs.journal_origin_summary(24, runner=lambda cmd: "")
    assert "adm" in empty[1]


def test_doctor_checks_journald(monkeypatch, tmp_path):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    monkeypatch.setattr(cs, "shutil_which", lambda n: "/usr/bin/" + n)

    def runner(cmd):
        if cmd[0] == "journalctl":
            return json.dumps({"_TRANSPORT": "kernel", "MESSAGE": "x"}) + "\n"
        return ""
    res = cs.doctor({"vault_log": str(tmp_path / "v.log")}, runner=runner)
    assert next(r for r in res if r[1] == "Log origin check")[0] == "OK"
    res = cs.doctor({"vault_log": str(tmp_path / "v.log")}, runner=lambda cmd: "")
    assert next(r for r in res if r[1] == "Log origin check")[0] == "WARN"


def test_the_assistant_and_the_lesson_get_the_origin(tmp_path):
    al = {"id": "cs-lin-003", "title": "SSH brute force", "cvss": 5.0, "entry_digest": "ab" * 32, "details": "x",
          "origin": "NOT GENUINE (journald): claims 'sshd' but was sent by the process 'logger'"}
    src = cs.assistant_sources({"vault_log": str(tmp_path / "v.log")}, alert=al)
    alert_src = next(body for title, body in [(t, b) for _, t, b in src] if title.startswith("Alert"))
    assert "Origin of the log line: NOT GENUINE" in alert_src


def test_cli():
    assert cs.expand_subcommand(["logs", "origin"]) == ["--log-origin"]
    h = cs.detection_health(RULES, now=2e9, stat=lambda p: (_ for _ in ()).throw(FileNotFoundError(p)))
    assert "LOG ORIGIN" in cs.detection_health_text(h)


# ---- on a real journald (runs where one is available) ------------------------------------------------------------------
@pytest.mark.skipif(not (os.path.exists("/run/systemd/journal/socket") and shutil.which("logger") and os.geteuid() == 0
                         and os.path.exists("/dev/log")),
                    reason="needs a running journald and root")
def test_real_journald_catches_logger_forging_sshd():
    jw = cs.JournalWatch()
    jw.poll()
    time.sleep(1)
    jw.poll()
    tag = f"cs-test-{os.getpid()}"
    subprocess.run(["logger", "-t", "sshd", f"Failed password for root from 203.0.113.9 port 22 ssh2 {tag}"], check=True)
    spoofs = []
    for _ in range(20):
        time.sleep(0.25)
        spoofs += jw.poll()
        if any(tag in s for s in spoofs):
            break
    jw.stop()
    assert any(tag in s and 'comm="logger"' in s for s in spoofs)


def test_a_service_started_by_systemd_is_not_forged():
    """Seen on Linux Mint 22 at boot: cron's first lines arrive through the stream systemd opened before running it."""
    e = entry("cron", "(CRON) INFO (pidfile fd = 3)", exe="/usr/lib/systemd/systemd-executor", comm="(cron)",
              transport="syslog")
    v, why = cs.log_origin(e)
    assert v == "verified" and "started by systemd" in why
    long = entry("systemd-logind", "x", exe="/usr/lib/systemd/systemd-executor", comm="(systemd-logind", transport="stdout")
    assert cs.log_origin(long)[0] == "verified"                                  # 15-character name, no ")"
    assert cs.log_origin(dict(e, _UID="1000"))[0] == "spoofed"                    # only root's systemd
    assert cs.log_origin(dict(e, _TRANSPORT="syslog"))[0] == "verified"           # 5.6.9 wrongly required 'stdout'
    assert cs.log_origin(dict(e, _EXE="/usr/bin/logger"))[0] == "spoofed"         # only systemd's spawner
    assert cs.log_origin(dict(e, _COMM="(bash)"))[0] == "spoofed"                 # only for the program claimed
    assert cs.log_origin(dict(e, _COMM="(c)"))[0] == "spoofed"                    # too short to tell
