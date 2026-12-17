"""v5.7.0, stage A: evidence that outlives the logs. On a real computer auditd kept about 40 minutes of records during an
upgrade, and eight alerts lost every record behind them. Now an alert carries its event's raw auditd records, their
SHA-256 is sealed in the chained vault entry, self-protection alerts are queued whatever the profile's minimum score,
and the self-check says how far back each log really goes."""
import gzip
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


def event(serial, comm="rm", exe="/usr/bin/rm", name="/var/log/auth.log", key="cs_logwipe"):
    return [f'type=SYSCALL msg=audit(1797418268.505:{serial}): arch=c000003e syscall=87 success=yes exit=0 a0=1 a1=2 '
            f'a2=2 a3=1 items=2 ppid=2 pid=3 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 '
            f'ses=3 comm="{comm}" exe="{exe}" subj=unconfined key="{key}"',
            f'type=CWD msg=audit(1797418268.505:{serial}): cwd="/root"',
            f'type=PATH msg=audit(1797418268.505:{serial}): item=0 name="/var/log/" inode=1 dev=103:02 mode=040755 '
            f'ouid=0 ogid=0 rdev=00:00 nametype=PARENT cap_fp=0',
            f'type=PATH msg=audit(1797418268.505:{serial}): item=1 name="{name}" inode=2 dev=103:02 mode=0100600 '
            f'ouid=0 ogid=0 rdev=00:00 nametype=DELETE cap_fp=0',
            f'type=PROCTITLE msg=audit(1797418268.505:{serial}): proctitle=726D002F7661722F6C6F672F617574682E6C6F67']


def run(lines):
    asm, out = cs.AuditEventAssembler(), []
    for line in lines:
        asm.note(line)
        for al in cs.evaluate_sigma_alerts(line, RULES, A):
            if asm.hold(line, al):
                continue
            out.append(al)
        out += asm.observe(line)
    return out + asm.tick() + asm.tick()


def cfg_for(tmp_path, min_cvss=0.0):
    return {"vault_log": str(tmp_path / "vault" / "audit.log"), "net_log_dir": "", "min_cvss": min_cvss, "watch_paths": []}


# ---- records kept with the alert --------------------------------------------------------------------------------------
def test_alert_carries_every_record_of_its_event():
    out = run(event(7))
    al = next(a for a in out if a["id"] == "cs-lin-019")
    assert len(al["records"]) == 5
    assert al["records"][0].startswith("type=SYSCALL") and al["records"][-1].startswith("type=PROCTITLE")
    assert al["files"] == ["/var/log/auth.log"]


def test_records_written_before_the_alerting_line_are_kept():
    asm = cs.AuditEventAssembler()
    lines = event(8)
    first, rest = lines[0], lines[1:]
    asm.note("type=EXECVE msg=audit(1797418268.505:8): argc=2 a0=\"rm\" a1=\"/var/log/auth.log\"")
    asm.note(first)
    asm.hold(first, {"id": "x"})
    for line in rest:
        asm.note(line)
        decided = asm.observe(line)
    assert decided and decided[0]["records"][0].startswith("type=EXECVE")


def test_records_are_capped_and_one_line_each():
    asm = cs.AuditEventAssembler()
    asm.note(event(9)[0])
    asm.hold(event(9)[0], {"id": "x"})
    for i in range(40):
        asm.note(f'type=PATH msg=audit(1797418268.505:9): item={i} name="/var/log/f{i}\nforged" nametype=DELETE')
    al = asm.tick() + asm.tick()
    recs = al[0]["records"]
    assert len(recs) == cs.EVIDENCE_MAX_RECORDS and all("\n" not in r and "|" not in r for r in recs)


def test_other_events_records_never_mix_in():
    asm = cs.AuditEventAssembler()
    asm.note(event(10)[0])
    asm.note(event(11)[0])
    asm.hold(event(10)[0], {"id": "x"})
    al = asm.tick() + asm.tick()
    assert all(":10)" in r for r in al[0]["records"])


# ---- sealed in the vault ----------------------------------------------------------------------------------------------
def test_digest_sealed_in_the_chained_entry_and_queued(tmp_path):
    cfg = cfg_for(tmp_path)
    al = {"id": "cs-lin-019", "title": "System Log Deleted or Truncated", "cvss": 8.6, "severity": "HIGH",
          "mitre": "T1685.006", "records": event(12)}
    entry = cs.append_tamper_evident_log(cfg, 8.6, "HIGH", "T1685.006", al["title"], alert=al)
    digest = cs.evidence_digest(cs.alert_evidence_records(al))
    assert f"[EVIDENCE:sha256:{digest}]" in entry and "| PREV_HASH:" in entry
    q = cs.all_alerts(cfg)[-1]
    assert q["evidence_sha256"] == digest and len(q["records"]) == 5
    siem = [json.loads(l) for l in open(cs.vault_paths(cfg)["siem"])][-1]
    assert siem["evidence_sha256"] == digest and "EVIDENCE" not in siem["title"]      # summaries show the plain title
    assert cs.check_vault(cfg)[0] == 0


def test_evidence_check_verifies_and_catches_tampering(tmp_path):
    cfg = cfg_for(tmp_path)
    al = {"id": "cs-lin-019", "title": "System Log Deleted or Truncated", "records": event(13)}
    cs.append_tamper_evident_log(cfg, 8.6, "HIGH", "T1685.006", al["title"], alert=al)
    key, _ = cs.load_vault_key(cfg)
    ok, text = cs.alert_evidence_text(cfg, "1", key=key)
    assert ok and "[VERIFIED]" in text and "command line: rm /var/log/auth.log" in text and "RFC 3227" in text
    path = cs.vault_paths(cfg)["alerts"]
    rows = [json.loads(l) for l in open(path)]
    rows[-1]["records"][1] = rows[-1]["records"][1].replace("/root", "/tmp")
    with open(path, "w") as f:
        f.write("".join(json.dumps(r) + "\n" for r in rows))
    ok, text = cs.alert_evidence_text(cfg, "1", key=key)
    assert not ok and "[TAMPER]" in text


def test_single_line_alerts_are_sealed_too(tmp_path):
    cfg = cfg_for(tmp_path)
    line = "Dec 16 10:00:00 oem sudo:     mint : TTY=pts/0 ; PWD=/home/mint ; USER=root ; COMMAND=/usr/bin/id"
    cs.append_tamper_evident_log(cfg, 6.0, "MEDIUM", "T1548.003", "Privileged Sudo Command Execution",
                                 alert={"id": "cs-lin-001", "evidence": line})
    q = cs.all_alerts(cfg)[-1]
    assert q["evidence_sha256"] == cs.evidence_digest([line]) and "records" in q


def test_alert_from_before_the_seal_is_explained(tmp_path):
    cfg = cfg_for(tmp_path)
    cs.append_tamper_evident_log(cfg, 8.6, "HIGH", "-", "old", alert={"id": "cs-lin-019"})
    ok, text = cs.alert_evidence_text(cfg, "1")
    assert ok and "before v5.7.0" in text


def test_no_seal_without_an_alert(tmp_path):
    entry = cs.append_tamper_evident_log(cfg_for(tmp_path), 0.0, "TRIAGE", "-", "Triage close x")
    assert "EVIDENCE" not in entry


def test_daemon_stores_the_records_of_an_auditd_alert(tmp_path, monkeypatch):
    audit = tmp_path / "audit.log"
    audit.write_text("")
    monkeypatch.setattr(cs, "AUDIT_LOG", str(audit))
    rules = [dict(r, logsource=str(audit)) if r.get("logsource") == A else r for r in RULES]
    monkeypatch.setattr(cs, "load_sigma_rules", lambda *a, **k: rules)
    monkeypatch.setattr(cs.FileIntegrityMonitor, "scan", lambda self, force=False: None)
    monkeypatch.setattr(cs.HealthMonitor, "check", lambda self: [])
    monkeypatch.setattr(cs.JournalWatch, "poll", lambda self: [])
    monkeypatch.setattr(cs, "write_heartbeat", lambda *a, **k: None)
    monkeypatch.setattr(cs, "write_seal", lambda *a, **k: None)
    monkeypatch.setattr(cs, "run_drift", lambda *a, **k: None)
    cfg = cfg_for(tmp_path)
    threading.Thread(target=cs.run_daemon, args=(cfg, 0.2, 3600), daemon=True).start()
    time.sleep(0.6)
    with open(audit, "a") as f:
        f.write("\n".join(event(20)) + "\n")
    alerts_file = cs.vault_paths(cfg)["alerts"]
    hit = []
    for _ in range(50):
        time.sleep(0.2)
        if os.path.exists(alerts_file):
            hit = [json.loads(line) for line in open(alerts_file) if '"cs-lin-019"' in line]
            if hit:
                break
    assert hit, "no alert stored"
    assert len(hit[0]["records"]) == 5 and hit[0]["evidence_sha256"]


# ---- self-protection alerts always reach the queue ----------------------------------------------------------------------
def test_self_protection_queued_below_the_minimum(tmp_path):
    cfg = cfg_for(tmp_path, min_cvss=7.0)
    cs.process_alert(cfg, {"id": "cs-lin-040", "title": "Security Layer Not Working (Daily Check)", "cvss": 6.5,
                           "severity": "MEDIUM", "mitre": "T1685.005"})
    cs.process_alert(cfg, {"id": "cs-lin-001", "title": "Privileged Sudo Command Execution", "cvss": 6.0,
                           "severity": "MEDIUM", "mitre": "T1548.003"})
    ids = [a["id"] for a in cs.all_alerts(cfg)]
    assert ids == ["cs-lin-040"]


def test_self_protection_rules_exist():
    known = {r["id"] for r in RULES}
    assert cs.SELF_PROTECTION_RULES <= known


# ---- how far back the logs go -------------------------------------------------------------------------------------------
def test_retention_measured_per_source(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    now = 1797500000.0
    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / "audit.log").write_text(f"type=SYSCALL msg=audit({int(now - 600)}.1:5): x\n")
    (audit / "audit.log.3").write_text(f"type=SYSCALL msg=audit({int(now - 3 * 86400)}.1:1): x\n")
    sur = tmp_path / "suricata"
    sur.mkdir()
    old = time.localtime(now - 2 * 3600)
    with gzip.open(sur / "fast.log.1.gz", "wt") as f:
        f.write(time.strftime("%m/%d/%Y-%H:%M:%S.000000  [**] x", old) + "\n")
    monkeypatch.setattr(cs, "shutil_which", lambda n: None)
    st, name, detail = cs.log_retention_check(now=now, sources=(("auditd", str(audit), r"^audit\.log(\.\d+)?$"),
                                                                ("Suricata", str(sur), r"^fast\.log(\.\d+)?(\.gz)?$")))
    assert name == "Log history" and st == "WARN"
    assert "auditd 3 d 0 h" in detail and "Suricata 2 h 0 min" in detail and "Suricata keep less than 24 h" in detail


def test_retention_ok_names_the_reference(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    now = 1797500000.0
    boots = ("IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY\n"
             " -3 1b2c... Mon 2026-11-30 08:00:01 WET Mon 2026-11-30 18:00:00 WET\n"
             "  0 9f8e... Wed 2026-12-16 23:40:10 WET Thu 2026-12-17 10:00:00 WET\n")
    monkeypatch.setattr(cs, "shutil_which", lambda n: "/usr/bin/journalctl")
    st, _, detail = cs.log_retention_check(runner=lambda c: boots, now=now, sources=())
    assert st == "OK" and detail.startswith("journald ") and "CIS Controls v8 8.10" in detail


def test_retention_needs_root(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cs.log_retention_check()[0] == "OK"


def test_a_large_fresh_auditd_space_is_still_filling_not_too_small(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(cs, "shutil_which", lambda n: None)
    now = 1797500000.0
    audit = tmp_path / "audit"
    audit.mkdir()
    (audit / "audit.log").write_text(f"type=SYSCALL msg=audit({int(now - 12 * 3600)}.1:5): x\n" + "y" * (12 * 2**20))
    conf = tmp_path / "auditd.conf"
    conf.write_text("max_log_file = 32\nnum_logs = 16\nmax_log_file_action = ROTATE\n")
    monkeypatch.setattr(cs, "AUDITD_CONF", str(conf))
    src = (("auditd", str(audit), r"^audit\.log(\.\d+)?$"),)
    real = cs.audit_capacity_hours
    monkeypatch.setattr(cs, "audit_capacity_hours", lambda age: real(age, str(conf), str(audit)))
    st, _, detail = cs.log_retention_check(now=now, sources=src)
    assert st == "OK" and "still filling" in detail and "auditd 12 h" in detail      # 512 MB at ~1 MB/h: weeks
    conf.write_text("max_log_file = 8\nnum_logs = 1\n")                               # 8 MB at ~1 MB/h: 8 hours
    st, _, detail = cs.log_retention_check(now=now, sources=src)
    assert st == "WARN" and "max_log_file and num_logs" in detail
