"""Health monitor, heartbeat and self-check (v4.12)."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

RULES = os.path.join(os.path.dirname(__file__), "..", "rules", "sigma_rules.json")


class Clock:
    def __init__(self, wall=1_765_150_000.0, boot=2000.0):
        self.w, self.b = wall, boot

    def tick(self, sec, wall_extra=0.0):
        self.w += sec + wall_extra
        self.b += sec


def _mon(tmp_path, clock, ntp="yes"):
    state = {"ntp": ntp}
    mon = cs.HealthMonitor(str(tmp_path / "health.log"), ntp=lambda: state["ntp"], wall=lambda: clock.w, boot=lambda: clock.b)
    return mon, state


def _rule(line):
    return (cs.evaluate_sigma_line(line, cs.load_sigma_rules("linux", [RULES]), cs.HEALTH_LOG) or {}).get("id")


def test_clock_set_back_is_reported_and_raises_cs_lin_023(tmp_path):
    clock = Clock()
    mon, _ = _mon(tmp_path, clock)
    clock.tick(3)
    assert mon.check() == []
    clock.tick(3, wall_extra=-3600)
    lines = mon.check()
    assert len(lines) == 1 and "CLOCK_JUMP delta=-3600s" in lines[0] and _rule(lines[0]) == "cs-lin-023"
    clock.tick(3)
    assert mon.check() == []                                # reported once, the new time becomes the reference


def test_suspend_is_not_a_clock_jump(tmp_path):
    clock = Clock()
    mon, _ = _mon(tmp_path, clock)
    clock.tick(8 * 3600)                                     # boot clock counts suspend, so both move together
    assert mon.check() == []


def test_ntp_unsynchronised_after_grace_once_and_recovery_is_not_an_alert(tmp_path):
    clock = Clock(boot=60.0)
    mon, st = _mon(tmp_path, clock, ntp="no")
    assert mon.check() == []                                 # just booted: NTP still starting
    clock.tick(cs.NTP_GRACE_SEC)
    lines = mon.check()
    assert len(lines) == 1 and "CLOCK_UNSYNCHRONISED" in lines[0] and _rule(lines[0]) == "cs-lin-022"
    clock.tick(cs.HEALTH_INTERVAL_SEC)
    assert mon.check() == []                                 # not repeated every 5 min
    st["ntp"] = "yes"
    clock.tick(cs.HEALTH_INTERVAL_SEC)
    lines = mon.check()
    assert "CLOCK_SYNCHRONISED" in lines[0] and _rule(lines[0]) is None
    assert (tmp_path / "health.log").read_text().count("\n") == 2


def test_heartbeat_goes_to_the_siem_export_only(tmp_path):
    cfg = {"vault_log": str(tmp_path / "audit.log")}
    rec = cs.write_heartbeat(cfg, [{}] * 28, fim_files=42, ntp="yes")
    assert rec["severity"] == "HEARTBEAT" and rec["version"] == cs.__version__ and "rule_id" not in rec
    assert not os.path.exists(cfg["vault_log"])              # not in the vault chain
    assert cs.last_heartbeat(cfg)["fim_files"] == 42
    assert "No detections" in cs.all_detections_report(cfg)  # never listed as a detection


def test_doctor_reports_failures_and_exit_code(tmp_path, monkeypatch):
    cfg = {"vault_log": str(tmp_path / "audit.log"), "net_log_dir": str(tmp_path / "missing")}
    monkeypatch.setattr(cs, "ntp_status", lambda: "no")
    monkeypatch.setattr(cs, "load_sigma_rules", lambda *a, **k: [{"id": "x", "logsource": str(tmp_path / "auth.log")}])
    monkeypatch.setattr(cs, "watch_paths", lambda rules, cfg: [str(tmp_path / "auth.log")])
    monkeypatch.setattr(cs, "shutil_which", lambda n: None)
    res = {n: (st, d) for st, n, d in cs.doctor(cfg, runner=lambda cmd: "inactive\n")}
    assert res["Detection service"][0] == "FAIL" and res["Clock (NTP)"][0] == "FAIL"
    assert res["Heartbeat"][0] == "WARN" and res["Remote mirror"][0] == "WARN"
    assert res[f"Log {tmp_path / 'auth.log'}"][0] == "WARN"
    text, code = cs.doctor_report(cs.doctor(cfg, runner=lambda cmd: "inactive\n"))
    assert code == 2 and "self-check" in text


def test_doctor_all_ok(tmp_path, monkeypatch):
    cfg = {"vault_log": str(tmp_path / "audit.log")}
    (tmp_path / "auth.log").write_text("x")
    (tmp_path / "fim-baseline.json").write_text("{}")
    cs.write_heartbeat(cfg, [{}], 1, "yes")
    monkeypatch.setattr(cs, "ntp_status", lambda: "yes")
    monkeypatch.setattr(cs, "rtc_check", lambda now=None: ("OK", "Hardware clock (RTC)", "kept in UTC, 0 s from the system clock"))
    monkeypatch.setattr(cs, "content_check", lambda c, now=None: ("OK", "Content (rules, playbooks, Academy)", "version x"))
    monkeypatch.setattr(cs, "watch_paths", lambda rules, cfg: [str(tmp_path / "auth.log")])
    monkeypatch.setattr(cs, "shutil_which", lambda n: None)
    monkeypatch.setattr(cs, "check_vault", lambda cfg: (0, "[OK] Vault is empty and ready."))
    monkeypatch.setattr(cs, "apt_trust_issues", lambda: ([], []))
    monkeypatch.setattr(cs, "resources_check", lambda runner: ("OK", "Service resources", "CPU 0.1%"))
    monkeypatch.setattr(cs, "log_sizes_check", lambda cfg: ("OK", "Log and vault sizes", "small"))
    monkeypatch.setattr(cs, "logrotate_check", lambda: ("OK", "Log rotation", "configured"))
    monkeypatch.setattr(cs, "log_retention_check", lambda runner, now=None: ("OK", "Log history", "auditd 30 d"))
    monkeypatch.setattr(cs, "yara_check", lambda: ("OK", "YARA rules", "1 rule file(s)"))
    monkeypatch.setattr(cs, "blackbox_check", lambda cfg, runner=None, now=None: ("OK", "Black box", "append-only"))
    monkeypatch.setattr(cs, "memory_check", lambda *a, **k: ("OK", "Memory acquisition", "optional"))
    monkeypatch.setattr(cs, "assistant_isolation_check", lambda runner: [])
    monkeypatch.setattr(cs, "AUDIT_LOG", str(tmp_path / "no-audit.log"))
    monkeypatch.setattr(os, "statvfs", lambda p: type("S", (), {"f_bavail": 10**6, "f_frsize": 4096, "f_blocks": 2 * 10**6})())
    results = cs.doctor(cfg, runner=lambda cmd: "active\n")
    assert all(st == "OK" for st, _, _ in results), results
    assert cs.doctor_report(results)[1] == 0


def test_health_log_is_watched():
    paths = cs.watch_paths(cs.load_sigma_rules("linux", [RULES]), {})
    assert cs.HEALTH_LOG in paths and json.load(open(RULES))


def test_reports_list_recent_clock_events(tmp_path):
    log = tmp_path / "health.log"
    log.write_text("2026-12-01T10:00:00.000Z oem cybershield-health: CLOCK_JUMP delta=-60000s expected=x now=y ntp=yes\n"
                   "2026-12-07T22:00:00.000Z oem cybershield-health: CLOCK_JUMP delta=-3600s expected=x now=y ntp=yes\n"
                   "2026-12-07T22:05:00.000Z oem cybershield-health: CLOCK_SYNCHRONISED ntp=yes\n"
                   "garbage\n")
    now = 1796688000.0                                      # 2026-12-08T00:00:00Z
    ev = cs.clock_events(str(log), now=now)
    assert ev == ["2026-12-07T22:00:00Z CLOCK_JUMP delta=-3600s expected=x now=y ntp=yes",
                  "2026-12-07T22:05:00Z CLOCK_SYNCHRONISED ntp=yes"]
    assert cs.clock_events(str(tmp_path / "none.log")) == []


def test_context_rules_say_no_technique_in_reports(tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "run_safe", lambda cmd, *a, **k: "x\n")
    case = tmp_path / "CASE-t"
    ev = {"case_id": "CASE-t", "master": str(case / "m"), "working": str(case / "w"),
          "report_path": str(tmp_path / "R" / "REPORT-1.pdf")}
    for d in (ev["master"], ev["working"]):
        os.makedirs(d)
    al = dict(cs.DEMO_ALERT, id="cs-lin-022", mitre="-", tactic="-", timestamp="2026-12-07T23:00:00Z")
    for text in ("No ATT&CK technique",):
        model = cs.build_report_model("incident", al, {"vault_log": str(tmp_path / "a.log")}, ev)
        dump = json.dumps(model, ensure_ascii=False)
        assert "-|-" not in dump and "- | -" not in dump and "(-)" not in dump and text in dump
