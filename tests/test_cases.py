"""Alert lifecycle, incidents and triage metrics (v4.10)."""
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / ".vault.key").write_text("ab" * 32)
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_USER", "mint")
    return {"vault_log": str(vault / "cybershield-audit.log"), "min_cvss": 7.0, "net_log_dir": "", "lang": "EN"}


def _raise(cfg, n=3):
    rules = {r["id"]: r for r in cs.load_sigma_rules("linux", [os.path.join(os.path.dirname(__file__), "..", "rules", "sigma_rules.json")])}
    for i in range(n):
        al = dict(rules["cs-lin-011"], details=f"oem su: pam_unix(su-l:auth): authentication failure; ruser=mint user=root #{i}")
        cs.process_alert(cfg, al)
    return cs.all_alerts(cfg)


def test_lifecycle_is_recorded_in_the_vault(cfg):
    alerts = _raise(cfg)
    newest = alerts[-1]["entry_digest"]
    assert cs.triage_alert(cfg, "1", "ack")[0]
    ok, msg = cs.triage_alert(cfg, "1", "ack")
    assert not ok and "already acknowledged" in msg
    ok, msg = cs.triage_alert(cfg, "1", "close")
    assert not ok and "verdict" in msg
    assert cs.triage_alert(cfg, newest[:10], "close", "fp", "typo at the prompt")[0]
    assert not cs.triage_alert(cfg, "1", "close", "tp")[0]                      # already closed
    assert cs.triage_alert(cfg, "1", "reopen", note="same user failed again later")[0]
    assert cs.triage_alert(cfg, "1", "close", "tp")[0]
    st = cs.alert_states(cfg)[newest]
    assert st["state"] == "closed" and st["verdict"] == "tp" and st["by"] == "mint" and len(st["notes"]) == 2
    log = open(cfg["vault_log"], encoding="utf-8").read()
    assert log.count("[TRIAGE]") == 4 and "verdict=fp: typo at the prompt" in log
    assert cs.check_vault(cfg)[0] == 0
    siem = [json.loads(l) for l in open(cs.vault_paths(cfg)["siem"], encoding="utf-8")]
    assert all(r["rule_id"] is None for r in siem if r["severity"] == "TRIAGE")   # never re-triggers the rule in a SIEM


def test_triage_needs_root_and_a_valid_reference(cfg, monkeypatch):
    _raise(cfg, 2)
    for ref, err in (("9", "no alert number 9"), ("zz", "at least 8 hex"), ("00000000", "0 alerts match")):
        ok, msg = cs.triage_alert(cfg, ref, "ack")
        assert not ok and err in msg
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    ok, msg = cs.triage_alert(cfg, "1", "ack")
    assert not ok and "sudo cybershield --ack 1" in msg


def _al(minutes_ago, ip="185.220.101.42", rule="cs-lin-003", digest=None, sla="15 min", now=None):
    now = now or datetime(2026, 12, 7, 22, 0, tzinfo=timezone.utc)
    ts = (now - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"id": rule, "timestamp": ts, "host": "oem", "cvss": 6.5, "sla": sla, "entry_digest": digest or f"{minutes_ago:064x}",
            "details": f"Failed password for root from {ip} port 22 ssh2"}


def test_incidents_group_by_host_subject_and_time():
    alerts = [_al(100), _al(90), _al(40), _al(85, ip="198.51.100.7")]
    alerts.sort(key=lambda a: a["timestamp"])
    incs = cs.build_incidents(alerts, {})
    sizes = sorted(len(i["alerts"]) for i in incs)
    assert sizes == [1, 1, 2]                       # 100+90 together, 40 after a 50-minute gap, other IP apart
    assert all(i["state"] == "new" for i in incs)


def test_metrics_fp_rate_mtta_mttr_and_sla():
    now = datetime(2026, 12, 7, 22, 0, tzinfo=timezone.utc)
    a1, a2 = _al(60, digest="a" * 64), _al(60, digest="b" * 64)
    t0 = now - timedelta(minutes=60)
    iso = lambda m: (t0 + timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    triage = [{"target": "a" * 64, "action": "ack", "timestamp": iso(5), "by": "mint"},
              {"target": "a" * 64, "action": "close", "verdict": "fp", "timestamp": iso(20), "by": "mint"}]
    m = cs.triage_metrics([a1, a2], cs.alert_states(None, triage), now=now)["cs-lin-003"]
    assert (m["alerts"], m["open"], m["closed"], m["fp"]) == (2, 1, 1, 1)
    assert m["tta"] == [5.0] and m["ttr"] == [20.0]
    assert m["sla_breach"] == 1                     # a2 unacknowledged for 60 min with a 15 min SLA
    assert cs.sla_minutes("4 h (Standard)") == 240 and cs.sla_minutes("n/a") is None


def test_cli_list_cases_metrics_and_all(cfg, monkeypatch, capsys):
    monkeypatch.setattr(cs, "load_config", lambda path=None: cfg)
    _raise(cfg, 2)
    cs.append_tamper_evident_log(cfg, 3.1, "LOW", "T1595", "Suricata Priority 3 Event", alert={"id": "cs-lin-010"}, queue=False)
    assert cs.main(["--ack", "1", "--note", "looking"]) == 0
    capsys.readouterr()
    assert cs.main(["--list"]) == 0
    out = capsys.readouterr().out
    assert "score >= 7.0" in out and "acknowledged" in out and "new" in out
    assert cs.main(["--list", "--all"]) == 0
    assert "cs-lin-010" in capsys.readouterr().out          # below the threshold, still listed with --all
    assert cs.main(["--cases"]) == 0
    assert "INC-" in capsys.readouterr().out
    assert cs.main(["--metrics"]) == 0
    assert "MTTA" in capsys.readouterr().out
    assert cs.main(["--close", "1"]) == 1                    # no verdict
