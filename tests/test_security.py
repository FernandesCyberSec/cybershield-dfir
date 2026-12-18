"""Security & behaviour tests for the Linux engine. Run with: python3 -m pytest -q tests/"""
import json
import os
import re
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from linux import cybershield_linux as cs  # noqa: E402

RULES = os.path.join(os.path.dirname(__file__), "..", "rules", "sigma_rules.json")


@pytest.fixture
def cfg(tmp_path):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / ".vault.key").write_text("a" * 64)
    nas = tmp_path / "nas"
    nas.mkdir()
    return {"lang": "EN", "min_cvss": 0.0, "net_log_dir": str(nas), "vault_log": str(vault / "audit.log"), "tlp": "TLP:AMBER"}


def lines(path):
    return [l for l in open(path, encoding="utf-8").read().splitlines() if l.strip()]


# ---------------------------------------------------------------- vault

def test_no_shell_evaluation_of_titles(cfg, tmp_path):
    marker = tmp_path / "PWNED"
    cs.append_tamper_evident_log(cfg, 8.8, "CRITICAL", "T1190", f"Payload: $(touch {marker}); id")
    assert not marker.exists()


def test_chain_verifies_and_mirror_written(cfg):
    cs.append_tamper_evident_log(cfg, 8.8, "CRITICAL", "T1190", "first")
    cs.append_tamper_evident_log(cfg, 6.0, "MEDIUM", "T1548", "second")
    assert cs.check_vault(cfg)[0] == 0
    assert len(os.listdir(cfg["net_log_dir"])) == 1
    assert "HMAC" in cs.check_vault(cfg)[1]


def test_edit_is_detected(cfg):
    cs.append_tamper_evident_log(cfg, 8.8, "CRITICAL", "T1190", "first")
    cs.append_tamper_evident_log(cfg, 6.0, "MEDIUM", "T1548", "second")
    data = lines(cfg["vault_log"])
    data[0] = data[0].replace("CRITICAL", "LOW")
    open(cfg["vault_log"], "w", encoding="utf-8").write("\n".join(data) + "\n")
    code, msg = cs.check_vault(cfg)
    assert code == 2 and "line 2" in msg


def test_truncation_is_detected(cfg):
    for i in range(3):
        cs.append_tamper_evident_log(cfg, 5.0, "LOW", "T0000", f"event {i}")
    data = lines(cfg["vault_log"])[:-1]
    open(cfg["vault_log"], "w", encoding="utf-8").write("\n".join(data) + "\n")
    code, msg = cs.check_vault(cfg)
    assert code == 2 and "head records 3" in msg


def test_truncation_with_forged_head_is_caught_by_mirror(cfg):
    for i in range(3):
        cs.append_tamper_evident_log(cfg, 5.0, "LOW", "T0000", f"event {i}")
    data = lines(cfg["vault_log"])[:-1]
    open(cfg["vault_log"], "w", encoding="utf-8").write("\n".join(data) + "\n")
    key, _ = cs.load_vault_key(cfg)
    cs._write_head(cfg["vault_log"] + ".head", len(data), cs.chain_digest(data[-1], key), "x")
    code, msg = cs.check_vault(cfg)
    assert code == 2 and "remote mirror" in msg


def test_rebuilt_chain_without_key_fails(cfg):
    """An attacker who rewrites the log and recomputes plain SHA-256 links cannot pass HMAC verification."""
    cs.append_tamper_evident_log(cfg, 8.8, "CRITICAL", "T1190", "real")
    forged, prev = [], cs.GENESIS
    for title in ("forged 1", "forged 2"):
        line = f"[2026-01-01T00:00:00Z] [HOST:x] [CVSS:1.0] [LOW] [T0] {title} | PREV_HASH:{prev}"
        forged.append(line)
        prev = cs.chain_digest(line, None)
    open(cfg["vault_log"], "w", encoding="utf-8").write("\n".join(forged) + "\n")
    cs._write_head(cfg["vault_log"] + ".head", 2, prev, "x")
    assert cs.check_vault(cfg)[0] == 2


def test_crlf_log_injection_cannot_forge_entries(cfg):
    cs.append_tamper_evident_log(cfg, 7.5, "HIGH", "T1110", "FakeUser\n[2026-01-01] [CVSS:0.0] ForgedLine | PREV_HASH:0000")
    assert len(lines(cfg["vault_log"])) == 1
    assert cs.check_vault(cfg)[0] == 0


def test_alert_queue_and_threshold_filtering(cfg):
    cfg["min_cvss"] = 7.0
    cs.process_alert(cfg, {"id": "low", "cvss": 3.0, "severity": "LOW", "mitre": "T", "title": "low", "details": "x"})
    cs.process_alert(cfg, {"id": "high", "cvss": 9.0, "severity": "HIGH", "mitre": "T", "title": "high", "details": "y",
                           "threshold": {"count": 5}})
    queued = cs.read_alerts(cfg, 10)
    assert [a["id"] for a in queued] == ["high"]
    assert "threshold" not in queued[0]
    assert len(lines(cfg["vault_log"])) == 2


# ---------------------------------------------------------------- IoCs & containment

def test_ioc_extraction():
    iocs = cs.extract_iocs("Dec 3 11:45:00 h sshd[1]: Failed password for invalid user root from 203.0.113.55 port 22 ssh2")
    assert iocs["ips"] == ["203.0.113.55"] and iocs["users"] == ["root"]
    assert cs.extract_iocs("from 2a01:4f8::1 port 22")["ips"] == ["2a01:4f8::1"]
    assert cs.extract_iocs("sudo: alice : COMMAND=/bin/ls /root")["commands"] == ["/bin/ls /root"]


@pytest.mark.parametrize("ip", ["127.0.0.1", "192.168.1.1", "10.0.0.5", "100.64.1.1", "169.254.1.1", "0.0.0.0",
                                "224.0.0.1", "::1", "fe80::1", "fd00::1", "::ffff:192.168.1.1", "not-an-ip", "8.8.8"])
def test_guardrail_refuses_internal_or_invalid(ip, cfg, monkeypatch):
    calls = []
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    ok, msg = cs.block_ip_safely(ip, cfg, runner=lambda *a, **k: calls.append(a))
    assert not ok and "guardrail" in msg and calls == []


def test_block_public_ip_uses_argv_and_prepend(cfg, monkeypatch):
    calls = []
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    monkeypatch.setattr(cs.shutil, "which", lambda name: "/usr/sbin/ufw")
    ok, _ = cs.block_ip_safely(" 8.8.8.8 ", cfg, runner=lambda argv, **k: calls.append(argv))
    assert ok and calls == [["ufw", "prepend", "deny", "from", "8.8.8.8", "to", "any"]]
    assert "blocked 8.8.8.8" in lines(cfg["vault_log"])[-1]


def test_block_requires_root(cfg, monkeypatch):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    ok, msg = cs.block_ip_safely("8.8.8.8", cfg, runner=lambda *a, **k: pytest.fail("must not run"))
    assert not ok and "root" in msg


# ---------------------------------------------------------------- detection

def test_rules_file_schema():
    rules = json.load(open(RULES, encoding="utf-8"))
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids)) >= 7
    for r in rules:
        assert r["platform"] in ("linux", "windows")
        assert 0.0 <= float(r["cvss"]) <= 10.0
        assert "cve" not in r, "use 'cwe'; generic CVE references were removed"
        assert r.get("sigma_id"), "every engine rule is compiled from a Sigma rule"
        if r["platform"] == "linux":
            assert r.get("logsource") and r.get("keyword_groups")
        else:
            assert isinstance(r.get("event_id"), int)


def test_rule_evaluation_and_logsource_scoping():
    rules = cs.load_sigma_rules("linux", [RULES])
    line = "Dec 3 11:45:00 host sshd[123]: Failed password for root from 185.220.101.42 port 22"
    assert cs.evaluate_sigma_line(line, rules, "/var/log/auth.log")["id"] == "cs-lin-003"
    assert cs.evaluate_sigma_line(line, rules, "/var/log/suricata/fast.log") is None
    assert cs.evaluate_sigma_line("[**] [1:2001219:20] ET SCAN [**] [Priority: 2] {TCP}", rules, "/var/log/suricata/fast.log")["id"] == "cs-lin-009"
    assert cs.evaluate_sigma_line("oem su: pam_unix(su:auth): authentication failure", rules, "/var/log/auth.log")["id"] == "cs-lin-011"
    assert cs.evaluate_sigma_line("oem su[7]: (to root) mint on pts/0", rules, "/var/log/auth.log")["id"] == "cs-lin-002"


def test_keywords_any_only_and_none():
    rules = [{"id": "r", "keywords_any": ["evil"], "keywords_none": ["benign"]}]
    assert cs.evaluate_sigma_line("very evil", rules)
    assert cs.evaluate_sigma_line("evil but benign", rules) is None
    assert cs.evaluate_sigma_line("anything", [{"id": "empty"}]) is None


def test_threshold_correlation():
    now = [0.0]
    c = cs.AlertCorrelator(clock=lambda: now[0])
    base = {"id": "cs-lin-003", "threshold": {"count": 3, "window_sec": 60, "group_by": "ip"}}
    fired = []
    for i in range(7):
        now[0] = i
        fired.append(c.submit(dict(base, details=f"Failed password for root from 185.220.101.42 port {i}")))
    assert [i for i, f in enumerate(fired) if f] == [2, 5]
    assert "3 events" in fired[2]["details"] and "185.220.101.42" in fired[2]["details"]
    now[0] = 1000  # outside the window: a single event does not fire
    assert c.submit(dict(base, details="Failed password from 185.220.101.42")) is None


def test_suppression():
    now = [0.0]
    c = cs.AlertCorrelator(clock=lambda: now[0])
    al = {"id": "x", "suppress_sec": 30, "details": "d"}
    assert c.submit(dict(al))
    now[0] = 10
    assert c.submit(dict(al)) is None
    now[0] = 45
    assert c.submit(dict(al))


def test_log_follower_partial_lines_rotation_and_late_files(tmp_path):
    log, late = tmp_path / "auth.log", tmp_path / "late.log"
    log.write_text("old line\n")
    f = cs.LogFollower([str(log), str(late)], from_end=True)
    assert f.poll() == []
    with open(log, "a") as fh:
        fh.write("one\ntw")
    assert [l for _, l in f.poll()] == ["one"]
    with open(log, "a") as fh:
        fh.write("o\n")
    assert [l for _, l in f.poll()] == ["two"]
    os.rename(log, tmp_path / "auth.log.1")
    log.write_text("after rotation\n")
    assert [l for _, l in f.poll()] == ["after rotation"]
    late.write_text("created later\n")
    assert [l for _, l in f.poll()] == ["created later"]


# ---------------------------------------------------------------- evidence

def test_custody_export(cfg, tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "run_safe", lambda argv, **k: f"output of {argv[0]}\n")
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)  # never chattr +i inside the test tree
    report = cs.execute_forensic_action("custody", {"id": "cs-lin-003", "title": "Unit Test", "cvss": 7.5, "mitre": "T1059",
                                                    "details": "from 185.220.101.42"}, cfg, base_dir=str(tmp_path / "ev"))
    assert os.path.exists(report)
    case = next(p for p in (tmp_path / "ev").iterdir() if p.name.startswith("CASE-cs-lin-003-"))
    master = case / "01_IMMUTABLE_MASTER"
    manifest = (master / "CHAIN-OF-CUSTODY.sha256").read_text().splitlines()
    names = sorted(r.split("  ", 1)[1] for r in manifest)
    assert names == sorted(p.name for p in master.iterdir() if p.name != "CHAIN-OF-CUSTODY.sha256")
    assert {"ACQUISITION.log", "ACQUISITION.sha256", "volatile_network_sockets.txt", "volatile_arp_cache.txt",
            "volatile_processes.txt", "volatile_sessions.txt", "volatile_tool_check.txt"} <= set(names)
    for row in manifest:
        digest, name = row.split("  ", 1)
        assert cs.sha256_file(master / name) == digest == cs.sha256_file(case / "02_WORKING_COPY" / name)
        assert (os.stat(master / name).st_mode & 0o777) == 0o444
    assert (os.stat(case).st_mode & 0o077) == 0, "evidence must not be group/world readable"


@pytest.mark.parametrize("action", ["incident", "volatile"])
def test_other_exports(cfg, tmp_path, monkeypatch, action):
    monkeypatch.setattr(cs, "run_safe", lambda argv, **k: "x\n")
    report = cs.execute_forensic_action(action, dict(cs.DEMO_ALERT), cfg, base_dir=str(tmp_path / "ev"))
    assert os.path.exists(report)


def test_gui_refuses_root(monkeypatch, cfg):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    monkeypatch.delenv("CYBERSHIELD_ALLOW_ROOT_GUI", raising=False)
    assert cs.launch_triage_gui(dict(cs.DEMO_ALERT), cfg) == 1


# ---------------------------------------------------------------- v4.2: su rule, actors, notifications

SU_PAM = "2026-12-03T14:16:35.277483+00:00 oem su: pam_unix(su-l:auth): authentication failure; logname=mint uid=1000 euid=0 tty=/dev/pts/0 ruser=mint rhost=  user=root"
SU_FAILED = "2026-12-03T14:16:37.974679+00:00 oem su[194410]: FAILED SU (to root) mint on pts/0"
SUDO_LINE = "2026-12-03T14:09:31.633144+00:00 oem sudo:     mint : PWD=/home/mint ; USER=root ; COMMAND=/usr/bin/mint-refresh-cache"


def test_su_rule_matches_both_log_formats_but_not_sudo():
    rules = cs.load_sigma_rules("linux", [RULES])
    assert cs.evaluate_sigma_line(SU_PAM, rules, "/var/log/auth.log")["id"] == "cs-lin-011"      # a password failure
    assert cs.evaluate_sigma_line(SU_FAILED, rules, "/var/log/auth.log") is None                # same attempt, already alerted
    assert cs.evaluate_sigma_line("oem su[7]: (to root) mint on pts/0", rules, "/var/log/auth.log")["id"] == "cs-lin-002"
    assert cs.evaluate_sigma_line(SUDO_LINE, rules, "/var/log/auth.log")["id"] == "cs-lin-001"
    assert cs.evaluate_sigma_line("oem su[1]: pam_unix(su-l:session): session closed for user root", rules, "/var/log/auth.log") is None


def test_one_su_attempt_is_one_alert():
    """A failed su writes two lines (PAM failure + FAILED SU): only the PAM line alerts, as a password failure."""
    assert _daemon_alerts([SU_PAM, SU_FAILED]) == ["cs-lin-011"]


@pytest.mark.parametrize("line, actors, targets", [
    (SU_PAM, ["mint"], ["root"]),
    (SU_FAILED, ["mint"], ["root"]),
    (SUDO_LINE, ["mint"], ["root"]),
    ("sshd[1]: Failed password for invalid user admin from 185.220.101.42 port 22 ssh2", [], ["admin"]),
    ("pam_unix(sudo:session): session opened for user root(uid=0) by mint(uid=1000)", [], ["root"]),
])
def test_actor_and_target_are_separated(line, actors, targets):
    iocs = cs.extract_iocs(line)
    assert iocs["actors"] == actors and iocs["users"] == targets


def test_invalid_rule_pattern_is_disabled(tmp_path):
    p = tmp_path / "rules.json"
    p.write_text(json.dumps([{"id": "bad", "platform": "linux", "pattern": "("}, {"id": "ok", "platform": "linux", "pattern": "x"}]))
    assert [r["id"] for r in cs.load_sigma_rules("linux", [str(p)])] == ["ok"]


def test_notifications_single_and_burst():
    alerts = [{"id": "cs-lin-002", "title": "su <test>", "cvss": 6.8, "severity": "MEDIUM", "details": SU_PAM, "entry_digest": "d1"}]
    [(summary, body, urgency, digest)] = cs.build_notifications(alerts)
    assert summary == "CyberShield: su <test>" and urgency == "normal" and digest == "d1"
    assert "mint → root" in body and "<" not in body
    burst = alerts * 3 + [{"id": "x", "title": "Suricata", "cvss": 8.8, "severity": "CRITICAL", "details": ""}]
    [(summary, body, urgency, digest)] = cs.build_notifications(burst, "EN")
    assert summary == "CyberShield: 4 new alerts" and "Suricata" in body and urgency == "critical" and digest is None
    assert cs.build_notifications([], "EN") == []


def test_find_alert_by_digest(cfg):
    cs.process_alert(cfg, {"id": "a", "cvss": 5, "severity": "LOW", "mitre": "T", "title": "first", "details": ""})
    cs.process_alert(cfg, {"id": "b", "cvss": 5, "severity": "LOW", "mitre": "T", "title": "second", "details": ""})
    second = cs.read_alerts(cfg, 1)[0]
    assert cs.find_alert(cfg, second["entry_digest"])["title"] == "second"
    assert cs.find_alert(cfg, "0" * 64) is None


def test_notifier_refuses_root_and_exits_quietly_without_group(cfg, monkeypatch):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    assert cs.run_notifier(cfg) == 1
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cs.shutil, "which", lambda name: "/usr/bin/notify-send")
    real_open = open

    def deny(path, *a, **k):
        if str(path).endswith("cybershield-alerts.jsonl"):
            raise PermissionError(path)
        return real_open(path, *a, **k)
    monkeypatch.setattr("builtins.open", deny)
    assert cs.run_notifier(cfg) == 0


# ---------------------------------------------------------------- v4.3: automatic console for severe alerts

@pytest.mark.parametrize("value, expected", [(None, None), ("off", None), ("OFF", None), (7.5, 7.5), ("8", 8.0),
                                             (11, None), (-1, None), ("abc", cs.DEFAULT_AUTO_OPEN)])
def test_auto_open_threshold(value, expected):
    assert cs.auto_open_threshold({"auto_open_min_cvss": value}) == expected
    assert cs.auto_open_threshold({}) == 7.5


def test_pick_auto_open():
    su = {"id": "su", "cvss": 6.8}
    suricata = {"id": "ids", "cvss": 8.8}
    win = {"id": "4720", "cvss": 8.0}
    assert cs.pick_auto_open([su], 7.5) is None
    assert cs.pick_auto_open([su, win, suricata], 7.5)["id"] == "ids"
    assert cs.pick_auto_open([{"id": "edge", "cvss": "7.5"}], 7.5)["id"] == "edge"
    assert cs.pick_auto_open([suricata], None) is None


def test_notifier_opens_one_console_at_a_time(cfg, tmp_path, monkeypatch):
    import threading
    import time as _time
    fake = tmp_path / "notify-send"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cs.shutil, "which", lambda name: str(fake))
    opened = []

    class Console:  # stands in for the console process
        def __init__(self, digest):
            self.digest, self.closed = digest, False
            opened.append(self)

        def poll(self):
            return 0 if self.closed else None

    cfg = dict(cfg, auto_open_min_cvss=7.5)
    threading.Thread(target=cs.run_notifier, kwargs={"cfg": cfg, "poll_sec": 0.05, "opener": Console}, daemon=True).start()
    _time.sleep(0.3)

    def alert(cvss, title):
        cs.process_alert(cfg, {"id": title, "cvss": cvss, "severity": "HIGH", "mitre": "T", "title": title, "details": ""})
        _time.sleep(0.3)

    alert(6.8, "su")             # below the threshold: notification only
    alert(8.8, "suricata 1")     # opens the console
    alert(8.8, "suricata 2")     # console still open: notification only
    opened[0].closed = True
    alert(8.5, "log cleared")    # previous console closed: opens again
    assert [o.digest for o in opened] == [cs.read_alerts(cfg, 3)[2]["entry_digest"], cs.read_alerts(cfg, 1)[0]["entry_digest"]]


def test_siem_export_names_the_rule_even_below_the_queue_threshold(cfg):
    cfg["min_cvss"] = 7.0
    cs.process_alert(cfg, {"id": "cs-lin-001", "cvss": 6.0, "severity": "MEDIUM", "mitre": "T", "title": "sudo", "details": ""})
    siem = [json.loads(l) for l in open(cs.vault_paths(cfg)["siem"], encoding="utf-8")]
    assert siem[-1]["rule_id"] == "cs-lin-001" and cs.read_alerts(cfg, 5) == []


# ---------------------------------------------------------------- mirror on a volume mounted at login (e.g. VeraCrypt)

def test_mirror_catches_up_entries_written_while_unmounted(cfg, tmp_path):
    import shutil as _sh
    nas = cfg["net_log_dir"]
    _sh.rmtree(nas)                                   # volume not mounted
    for i in range(3):
        cs.append_tamper_evident_log(cfg, 5.0, "LOW", "T0000", f"while unmounted {i}")
    assert not os.path.exists(nas), "nothing is created where the volume would be mounted"
    assert "not found" in cs.check_vault(cfg)[1]
    os.makedirs(nas)                                  # volume mounted, folder empty
    assert "nothing mirrored yet" in cs.check_vault(cfg)[1]
    assert cs.sync_mirror(cfg) == 3
    assert cs.sync_mirror(cfg) == 0, "idempotent"
    cs.append_tamper_evident_log(cfg, 5.0, "LOW", "T0000", "after mount")
    code, msg = cs.check_vault(cfg)
    assert code == 0 and "cross-checked (4 entries)" in msg


def test_late_mounted_read_only_mirror_restarts_once(cfg, monkeypatch):
    def read_only(_cfg):
        raise OSError(cs.errno.EROFS, "Read-only file system")
    monkeypatch.setattr(cs, "sync_mirror", read_only)
    with pytest.raises(SystemExit) as e:
        cs.maintain_mirror(cfg, present_at_start=False)
    assert e.value.code == 75
    assert cs.maintain_mirror(cfg, present_at_start=True) == 0, "a volume read-only from the start must not cause a restart loop"


def test_other_mirror_errors_never_restart(cfg, monkeypatch):
    def denied(_cfg):
        raise OSError(cs.errno.EACCES, "Permission denied")
    monkeypatch.setattr(cs, "sync_mirror", denied)
    assert cs.maintain_mirror(cfg, present_at_start=False) == 0


def test_no_mirror_configured(cfg):
    cfg["net_log_dir"] = ""
    assert cs.mirror_path(cfg) is None and cs.sync_mirror(cfg) == 0 and cs.maintain_mirror(cfg, False) == 0


def test_known_false_positives_from_sigma_reach_the_alert():
    """The Sigma `falsepositives` of a rule travel with the alert, so the console and the PDF can show them."""
    rules = cs.load_sigma_rules()
    al = cs.evaluate_sigma_line("12/03/2026-19:12:38.784017  [**] [1:2210054:1] SURICATA STREAM excessive retransmissions [**] "
                                "[Classification: Generic Protocol Command Decode] [Priority: 3] {TCP} 172.67.157.37:443 -> 192.168.88.249:55056",
                                rules, "/var/log/suricata/fast.log")
    assert al["id"] == "cs-lin-010" and al["cvss"] < 4
    assert "retransmissions" in cs.known_false_positives(al)
    assert cs.known_false_positives({"falsepositives": ["a|b\nc"]}) == "a b c"
    assert cs.known_false_positives({}) == ""


def test_report_digest_sidecar_is_sha256sum_format(tmp_path):
    rep = tmp_path / "SECURITY-INCIDENT-x.pdf"
    rep.write_bytes(b"%PDF-1.4 report")
    digest = cs.write_report_digest(str(rep))
    assert (tmp_path / "SECURITY-INCIDENT-x.pdf.sha256").read_text() == f"{digest}  SECURITY-INCIDENT-x.pdf\n"
    assert subprocess.run(["sha256sum", "-c", "SECURITY-INCIDENT-x.pdf.sha256"], cwd=tmp_path, capture_output=True).returncode == 0


def test_sealed_report_detects_later_edit(cfg, tmp_path, monkeypatch):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    rep = tmp_path / "SECURITY-INCIDENT-y.pdf"
    rep.write_bytes(b"%PDF-1.4 original")
    cs.write_report_digest(str(rep))
    ok, msg = cs.seal_report(str(rep), cfg)
    assert ok, msg
    assert cs.verify_report(str(rep), cfg)[0] == 0
    rep.write_bytes(b"%PDF-1.4 edited")                       # attacker edits the report and rewrites the sidecar
    cs.write_report_digest(str(rep))
    code, out = cs.verify_report(str(rep), cfg)
    assert code == 1 and "Vault: MISMATCH" in out and "Sidecar SECURITY-INCIDENT-y.pdf.sha256: OK" in out


def test_seal_refuses_a_report_changed_since_export(cfg, tmp_path, monkeypatch):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    rep = tmp_path / "r.pdf"
    rep.write_bytes(b"a")
    cs.write_report_digest(str(rep))
    rep.write_bytes(b"b")
    ok, msg = cs.seal_report(str(rep), cfg)
    assert not ok and "MISMATCH" in msg


def test_report_explains_how_to_verify_itself():
    steps = cs.report_integrity_steps("/x/Relatorios-SOC/SECURITY-INCIDENT-1.pdf")
    assert "R='SECURITY-INCIDENT-1.pdf'" in steps and 'sha256sum -c "$R.sha256"' in steps
    assert '--verify-report "$R"' in steps and "cannot hold its own hash" in steps


def test_volatile_capture_is_hashed_at_acquisition(cfg, tmp_path):
    path = cs.execute_forensic_action("volatile", dict(cs.DEMO_ALERT, timestamp="t"), cfg, base_dir=str(tmp_path / "ev"))
    case = next(p for p in (tmp_path / "ev").iterdir() if p.name.startswith("CASE-"))
    master = case / "01_IMMUTABLE_MASTER"
    acq = (master / "ACQUISITION.sha256").read_text().splitlines()
    assert sorted(l.split("  ")[1] for l in acq) == sorted(p.name for p in master.glob("volatile_*"))
    assert acq[0].endswith("  volatile_network_sockets.txt")                    # active sessions first
    assert subprocess.run(["sha256sum", "-c", "ACQUISITION.sha256"], cwd=master, capture_output=True).returncode == 0
    assert os.path.isfile(path + ".sha256")


def _failures(user, n):
    return [f"Dec  7 21:3{i}:00 oem su[1{i}]: pam_unix(su:auth): authentication failure; logname=mint uid=1000 euid=0 "
            f"tty=pts/1 ruser=mint rhost=  user={user}" for i in range(n)]


def _daemon_alerts(lines):
    """What the daemon loop emits for these lines (evaluate_sigma_alerts + correlator), in order."""
    rules = cs.load_sigma_rules("linux", [RULES])
    t = [0.0]
    corr = cs.AlertCorrelator(clock=lambda: t[0])
    out = []
    for line in lines:
        t[0] += 10
        for al in cs.evaluate_sigma_alerts(line, rules, "/var/log/auth.log"):
            al = corr.submit(al)
            if al:
                out.append(al["id"])
    return out


def test_every_password_failure_alerts_and_three_escalate():
    assert _daemon_alerts(_failures("root", 2)) == ["cs-lin-011", "cs-lin-011"]
    assert _daemon_alerts(_failures("root", 3)) == ["cs-lin-011", "cs-lin-011", "cs-lin-011", "cs-lin-012"]


def test_escalation_counts_per_account():
    lines = _failures("root", 2) + _failures("mint", 1)
    assert _daemon_alerts(lines) == ["cs-lin-011"] * 3


def test_ssh_brute_force_still_silent_until_threshold():
    line = "Dec  7 21:40:00 oem sshd[9]: Failed password for root from 203.0.113.7 port 2222 ssh2"
    assert _daemon_alerts([line] * 4) == []
    assert _daemon_alerts([line] * 5) == ["cs-lin-003"]


def _pdf_pages(path):
    with open(path, "rb") as f:
        return len(re.findall(rb"/Type /Page[^s]", f.read()))


ISO_MS = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")


def _model(action, cfg, tmp_path, monkeypatch, out="x\n", **alert_extra):
    monkeypatch.setattr(cs, "run_safe", lambda cmd, *a, **k: out)
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    case = tmp_path / "CASE-test"
    ev = {"case_id": "CASE-test", "master": str(case / "01_IMMUTABLE_MASTER"), "working": str(case / "02_WORKING_COPY"),
          "report_path": str(tmp_path / "Relatorios-SOC" / "REPORT-1.pdf")}
    for d in (ev["master"], ev["working"]):
        os.makedirs(d)
    alert = dict(cs.DEMO_ALERT, timestamp="2026-12-07T21:00:00Z", **alert_extra)
    return cs.build_report_model(action, alert, cfg, ev), ev


@pytest.mark.parametrize("action", ["incident", "volatile", "custody"])
@pytest.mark.parametrize("lang", ["EN"])
def test_forensic_report_states_what_a_court_report_needs(action, lang, cfg, tmp_path, monkeypatch):
    """SWGDE 18-Q-002 / ACPO: request and authority, the system, the tool, each acquisition, facts vs interpretation,
    timeline, custody and disposition, integrity, declaration."""
    m, ev = _model(action, dict(cfg, lang=lang), tmp_path, monkeypatch)
    t = cs.REPORT_TEXT[lang]
    assert m["lang"] == lang and m["title"] == t[f"title_{action}"]
    req = dict(m["request"])
    assert req[t["k_legal"]] == t["def_legal"] and req[t["k_purpose"]] and req[t["k_scope"]]
    system = dict(m["system"])
    for key in ("sys_hostname", "sys_os", "sys_kernel", "sys_machine_id", "sys_tz", "sys_ntp", "sys_boot"):
        assert system[t[key]]
    tool = dict(m["tool"])
    assert cs.sha256_file(os.path.realpath(cs.__file__)) in tool[t["tool_engine"]]
    assert m["acquisition"] and m["commands"]
    for row in m["acquisition"]:                                   # each item: when, what, how big, hash, how
        assert ISO_MS.match(row["utc"]) and row["command"]
        assert cs.sha256_file(os.path.join(ev["master"], row["file"])) == row["sha256"]
    log = open(os.path.join(ev["master"], "ACQUISITION.log"), encoding="utf-8").read().splitlines()
    assert log[0].startswith("# CyberShield DFIR acquisition log") and len(log) == 1 + len(m["acquisition"])
    times = [a for a, _ in m["timeline"] if ISO_MS.match(a)]
    assert times == sorted(times)
    assert m["custody"][0][1] == t["c_collect"].format(exhibits=cs.exhibit_span(m["acquisition"])) and ev["master"] in m["disposition"]
    ids = [r["exhibit"] for r in m["acquisition"]]
    assert ids == [f"EX-{i:02d}" for i in range(1, len(ids) + 1)]               # exhibits numbered in acquisition order
    assert all(r["description"] for r in m["acquisition"])
    assert all(any(i in title for title, _ in m["facts"]) for i in ids)          # each exhibit's excerpt is labelled
    assert m["limits"] and m["interpretation"] and "sha256sum -c" in m["integrity"]
    if action == "custody":
        n = len(m["acquisition"]) + 2                                            # exhibits + ACQUISITION.log/.sha256
        assert m["custody"][1][5] == t["c_copies"].format(ok=n, n=n)


def test_report_fields_come_from_the_config(cfg, tmp_path, monkeypatch):
    conf = dict(cfg, report_org="ACME SOC", report_legal_basis="Mandado n.º 12/2026", report_requester="Dr. Silva",
                report_examiner_role="Perito forense certificado", report_retention="5 anos")
    m, _ = _model("incident", conf, tmp_path, monkeypatch)
    req = dict(m["request"])
    assert m["org"] == "ACME SOC" and "Mandado n.º 12/2026" in req.values() and "Dr. Silva" in req.values()
    assert m["role"] == "Perito forense certificado" and "5 anos" in m["disposition"]


def test_long_evidence_is_excerpted_but_the_log_line_never(cfg, tmp_path, monkeypatch):
    long_out = "\n".join(f"line {i}" for i in range(400))
    line = "Dec  7 21:30:01 oem sshd[1]: Failed password for root from 185.220.101.42 port 2222 ssh2 " * 4
    m, ev = _model("incident", cfg, tmp_path, monkeypatch, out=long_out, details=line)
    assert m["logline"] == line and m["key_fact"] == line
    assert all(len(body.splitlines()) <= 12 for _, body in m["facts"])
    assert open(os.path.join(ev["master"], "incident_sessions_who.txt"), encoding="utf-8").read() == long_out


@pytest.mark.parametrize("lang, page_word", [("EN", b"Page 1 of ")])
def test_pdf_has_summary_page_annexes_and_page_x_of_y(lang, page_word, cfg, tmp_path, monkeypatch):
    rl_config = pytest.importorskip("reportlab.rl_config")
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    m, ev = _model("custody", dict(cfg, lang=lang), tmp_path, monkeypatch)
    path = cs.render_report_pdf(m, ev["report_path"])
    n = _pdf_pages(path)
    data = open(path, "rb").read()
    last = f"Page {n} of {n}".encode()
    assert n >= 3 and page_word in data and last in data


def test_text_report_when_reportlab_is_missing(cfg, tmp_path, monkeypatch):
    m, ev = _model("volatile", cfg, tmp_path, monkeypatch)
    path = cs.render_report_text(m, str(tmp_path / "r.txt"))
    text = open(path, encoding="utf-8").read()
    for key in ("s_request", "s_system", "s_tool", "s_acq", "s_facts", "s_interp", "s_timeline", "s_custody", "s_integrity", "s_sign"):
        assert cs.REPORT_TEXT["EN"][key] in text


def test_reports_are_in_english_even_with_an_old_portuguese_setting(cfg, tmp_path, monkeypatch):
    """v4.17: international English only. A 'lang': 'PT' left in an old config changes nothing."""
    m, _ = _model("incident", dict(cfg, lang="PT"), tmp_path, monkeypatch)
    assert m["lang"] == "EN" and m["title"] == cs.REPORT_TEXT["EN"]["title_incident"]
    assert list(cs.REPORT_TEXT) == ["EN"] and list(cs.NOTIFY_TEXT) == ["EN"] and list(cs.UI) == ["EN"]
    text = open(cs.render_report_text(m, str(tmp_path / "r.txt")), encoding="utf-8").read()
    assert not re.search("[ãõçáéíóúâêô]", text)


@pytest.mark.parametrize("score, label", [(10, "CRITICAL"), (9.0, "CRITICAL"), (8.9, "HIGH"), (7.0, "HIGH"), (6.9, "MEDIUM"),
                                          (4.0, "MEDIUM"), (3.9, "LOW"), (0.1, "LOW"), (0, "NONE"), ("n/a", "NONE")])
def test_severity_bands_follow_cvss_v31(score, label):
    assert cs.severity_band(score)[0] == label


def test_every_rule_label_matches_its_score_band():
    """The Sigma level shown next to the score must name the same CVSS v3.1 band (8.8 cannot be CRITICAL)."""
    for r in json.load(open(RULES, encoding="utf-8")):
        assert r["severity"] == cs.severity_band(r["cvss"])[0], (r["id"], r["cvss"], r["severity"])


def test_badge_colours_are_distinct_and_readable():
    def lum(hex_colour):
        c = [int(hex_colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        c = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
    bgs = [b[2] for b in cs.SEVERITY_BANDS]
    assert len(set(bgs)) == len(bgs)
    for _, label, bg, fg in cs.SEVERITY_BANDS:
        hi, lo = sorted((lum(bg), lum(fg)), reverse=True)
        assert (hi + 0.05) / (lo + 0.05) >= 4.5, label          # WCAG AA for the badge text


def test_windows_console_uses_the_same_bands():
    ps = open(os.path.join(os.path.dirname(__file__), "..", "windows", "cybershield_win.ps1"), encoding="utf-8-sig").read()
    found = re.findall(r'@\{ Min = ([\d.]+); Label = "(\w+)"; Background = "(#[0-9a-f]{6})"; Foreground = "(#[0-9a-f]{6})" \}', ps)
    assert [(float(m), l, b, f) for m, l, b, f in found] == list(cs.SEVERITY_BANDS)
    assert 'Name="BadgeSev"' in ps and "Get-CsSeverityBand $Alert.cvss" in ps


def test_notification_urgency_follows_the_score():
    assert cs._urgency({"cvss": 7.0}) == "critical" and cs._urgency({"cvss": 5.3}) == "normal"
    assert cs._urgency({"cvss": 3.1}) == "low"


@pytest.mark.parametrize("lang", ["EN"])
def test_every_report_carries_the_disclaimer_and_mitre_notice(lang, cfg, tmp_path, monkeypatch):
    rl_config = pytest.importorskip("reportlab.rl_config")
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    m, ev = _model("incident", dict(cfg, lang=lang), tmp_path, monkeypatch)
    t = cs.REPORT_TEXT[lang]
    assert (t["k_nature"], t["disclaimer_short"]) in m["doc_control"]
    for word in ("MIT", "without warranty", "liability"):
        assert word in t["disclaimer"]
    assert "registered trademark" in t["mitre_notice"]
    pdf = open(cs.render_report_pdf(m, ev["report_path"]), "rb").read()
    assert pdf.count(b"MIT") >= _pdf_pages(ev["report_path"])          # footer disclaimer on every page
    text = open(cs.render_report_text(m, str(tmp_path / "r.txt")), encoding="utf-8").read()
    assert t["disclaimer"] in text and t["mitre_notice"] in text


def test_acceptance_of_the_terms_is_recorded_in_the_vault(cfg, monkeypatch):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    assert cs.record_acceptance(cfg, "mint")[0] is False                   # root only
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    ok, msg = cs.record_acceptance(cfg, "mint (typed YES)")
    assert ok and cs.__version__ in msg
    log = open(cs.vault_paths(cfg)["log"], encoding="utf-8").read()
    assert "[ACCEPTED]" in log and "Terms accepted by mint (typed YES)" in log and "MIT License" in log
    assert cs.check_vault(cfg)[0] == 0


def test_notice_and_readme_cover_licence_liability_and_trademarks():
    root = os.path.join(os.path.dirname(__file__), "..")
    notice = open(os.path.join(root, "NOTICE"), encoding="utf-8").read()
    readme = open(os.path.join(root, "README.md"), encoding="utf-8").read()
    assert "MIT License" in notice and "no liability" in notice.lower() and "The MITRE Corporation" in notice
    assert "Aviso legal (PT)" in readme and "MITRE ATT&CK®" in readme and "NOTICE" in readme
    installer = open(os.path.join(root, "linux", "install-linux.sh"), encoding="utf-8").read()
    assert "--record-acceptance" in installer and "EOF_TERMS" in installer
