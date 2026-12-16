"""v5.6.13: every alert keeps its whole log line and, for auditd, named fields (program, binary, session, terminal,
user, rule key, files); cs-lin-019 no longer fires on APT's solver dump, Lynis's own report, or acct's savelog
renaming pacct.0.gz to pacct.1.gz at once. Found on a real computer: the stored alerts had lost comm= and exe=."""
import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
RULES = cs.load_sigma_rules("linux", [os.path.join(ROOT, "rules/sigma_rules.json")])
A = "/var/log/audit/audit.log"


def event(serial, comm, exe, files, syscall=87, ses="4294967295", tty="(none)", proctitle="2F62696E2F726D"):
    out = [f'type=SYSCALL msg=audit(1797418268.505:{serial}): arch=c000003e syscall={syscall} success=yes exit=0 a0=1 '
           f'a1=2 a2=2 a3=1 items={len(files) + 1} ppid=24191 pid=124462 auid=4294967295 uid=0 gid=0 euid=0 suid=0 '
           f'fsuid=0 egid=0 sgid=0 fsgid=0 tty={tty} ses={ses} comm="{comm}" exe="{exe}" subj=unconfined key="cs_logwipe"',
           f'type=CWD msg=audit(1797418268.505:{serial}): cwd="/"',
           f'type=PATH msg=audit(1797418268.505:{serial}): item=0 name="{os.path.dirname(files[0])}/" inode=1 dev=103:02 '
           f'mode=040755 ouid=0 ogid=0 rdev=00:00 nametype=PARENT cap_fp=0']
    for i, f in enumerate(files, 1):
        out.append(f'type=PATH msg=audit(1797418268.505:{serial}): item={i} name="{f}" inode={i + 1} dev=103:02 '
                   f'mode=0100600 ouid=0 ogid=0 rdev=00:00 nametype=DELETE cap_fp=0')
    out.append(f'type=PROCTITLE msg=audit(1797418268.505:{serial}): proctitle={proctitle}')
    return out


def decide(lines, stat=None, monkeypatch=None):
    if monkeypatch and stat:
        monkeypatch.setattr(cs, "_fresh_archive", lambda path, s=None: cs.__dict__["_fresh_archive_real"](path, stat))
    asm, out = cs.AuditEventAssembler(), []
    for line in lines:
        for al in cs.evaluate_sigma_alerts(line, RULES, A):
            if (al.get("path_exclude") or al.get("rotate_logs")) and asm.hold(line, al):
                continue
            out.append(al)
        out += asm.observe(line)
    return out


cs.__dict__.setdefault("_fresh_archive_real", cs._fresh_archive)


# ---- the whole line and named fields ----------------------------------------------------------------------------------
def test_every_alert_carries_its_whole_line():
    line = event(1, "rm", "/usr/bin/rm", ["/var/log/auth.log"], ses="3", tty="pts0")[0]
    al = cs.evaluate_sigma_alerts(line, RULES, A)[0]
    assert al["_line"] == line and len(al["details"]) <= 240 and 'exe="/usr/bin/rm"' not in al["details"]


def test_audit_fields_are_named_and_decoded():
    f = cs.audit_fields(event(2, "unattended-upgr", "/usr/bin/python3.12", ["/x"])[0])
    assert f["comm"] == "unattended-upgr" and f["exe"] == "/usr/bin/python3.12" and f["ses"] == "4294967295"
    assert f["syscall"] == "87" and f["key"] == "cs_logwipe" and f["tty"] == "(none)"
    assert cs.audit_fields('type=SYSCALL syscall=59 comm=6D7920736372697074 exe="/tmp/x"')["comm"] == "my script"
    assert cs.audit_fields("") == {}


# ---- cs-lin-019: what a real computer showed --------------------------------------------------------------------------
def test_apt_solver_dump_deleted_by_unattended_upgrades_is_not_an_alert():
    assert decide(event(3, "unattended-upgr", "/usr/bin/python3.12", ["/var/log/apt/eipp.log.xz"])) == []


def test_apt_history_or_auth_log_deleted_still_alerts_with_files_and_fields():
    out = decide(event(4, "unattended-upgr", "/usr/bin/python3.12", ["/var/log/apt/eipp.log.xz",
                                                                     "/var/log/apt/history.log"]))
    assert [a["id"] for a in out] == ["cs-lin-019"]
    assert out[0]["files"] == ["/var/log/apt/eipp.log.xz", "/var/log/apt/history.log"]
    out = decide(event(5, "rm", "/usr/bin/rm", ["/var/log/auth.log"], ses="3", tty="pts0"))
    assert [a["id"] for a in out] == ["cs-lin-019"]


def test_lynis_rewriting_its_own_report_is_not_an_alert_but_another_log_is():
    assert decide(event(6, "lynis", "/usr/bin/dash", ["/var/log/lynis.log"], syscall=257)) == []
    assert decide(event(7, "lynis", "/usr/bin/dash", ["/var/log/lynis-report.dat"], syscall=257)) == []
    assert [a["id"] for a in decide(event(8, "lynis", "/usr/bin/dash", ["/var/log/syslog"], syscall=257))] == ["cs-lin-019"]


class St:
    def __init__(self, ago):
        self.st_ctime = time.time() - ago


def test_fresh_next_archive_only():
    assert cs._fresh_archive("/var/log/account/pacct.0", lambda p: St(5))
    assert not cs._fresh_archive("/var/log/account/pacct.0", lambda p: St(86400))      # yesterday's: an attacker's chance
    assert not cs._fresh_archive("/var/log/account/pacct", lambda p: St(5))            # the live log is not numbered

    def missing(p):
        raise FileNotFoundError(p)
    assert not cs._fresh_archive("/var/log/account/pacct.0", missing)
    asked = []
    cs._fresh_archive("/var/log/account/pacct.0", lambda p: asked.append(p) or St(1))
    assert asked == ["/var/log/account/pacct.1.gz"]


def test_savelog_compressing_pacct0_is_judged_by_the_fresh_archive(monkeypatch):
    lines = event(9, "gzip", "/usr/bin/gzip", ["/var/log/account/pacct.0"], syscall=263)
    monkeypatch.setattr(cs.os.path, "exists", lambda p: False)                 # pacct.0.gz already renamed
    monkeypatch.setattr(cs, "_fresh_archive", lambda path, stat=None: cs._fresh_archive_real(path, lambda p: St(3)))
    assert decide(lines) == []
    monkeypatch.setattr(cs, "_fresh_archive", lambda path, stat=None: cs._fresh_archive_real(path, lambda p: St(9000)))
    assert [a["id"] for a in decide(lines)] == ["cs-lin-019"]


# ---- through the real daemon: the stored alert keeps the evidence and the fields ---------------------------------------
def test_the_daemon_stores_the_whole_line_and_the_fields(tmp_path, monkeypatch):
    audit = tmp_path / "audit.log"
    audit.write_text("")
    rules = []
    for r in RULES:
        r = dict(r)
        if r.get("logsource") == A:
            r["logsource"] = str(audit)
        rules.append(r)
    monkeypatch.setattr(cs, "load_sigma_rules", lambda *a, **k: rules)
    monkeypatch.setattr(cs.FileIntegrityMonitor, "scan", lambda self, force=False: None)
    monkeypatch.setattr(cs.HealthMonitor, "check", lambda self: [])
    monkeypatch.setattr(cs.JournalWatch, "poll", lambda self: [])
    monkeypatch.setattr(cs, "write_heartbeat", lambda *a, **k: None)
    monkeypatch.setattr(cs, "write_seal", lambda *a, **k: None)
    monkeypatch.setattr(cs, "run_drift", lambda *a, **k: None)
    cfg = {"vault_log": str(tmp_path / "vault" / "audit.log"), "net_log_dir": "", "min_cvss": 0.0, "watch_paths": []}
    threading.Thread(target=cs.run_daemon, args=(cfg, 0.2, 3600), daemon=True).start()
    time.sleep(0.6)
    with open(audit, "a") as f:
        f.write("\n".join(event(10, "rm", "/usr/bin/rm", ["/var/log/auth.log"], ses="3", tty="pts0")) + "\n")
    alerts_file = cs.vault_paths(cfg)["alerts"]
    hit = []
    for _ in range(50):
        time.sleep(0.2)
        if os.path.exists(alerts_file):
            hit = [json.loads(line) for line in open(alerts_file) if '"cs-lin-019"' in line]
            if hit:
                break
    assert hit, "no alert stored"
    a = hit[0]
    assert 'comm="rm" exe="/usr/bin/rm"' in a["evidence"]
    assert a["fields"]["comm"] == "rm" and a["fields"]["exe"] == "/usr/bin/rm" and a["fields"]["ses"] == "3"
    assert a["files"] == ["/var/log/auth.log"]
