"""v5.7.0, stage D: an honest verdict when the evidence decides nothing, a close-rule message that says when nothing was
closed, and the vault light showing root's last verification instead of a warning for every normal user."""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402


def cfg_for(tmp_path):
    return {"vault_log": str(tmp_path / "vault" / "audit.log"), "net_log_dir": "", "min_cvss": 0.0, "watch_paths": []}


def test_undetermined_is_a_verdict(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    cfg = cfg_for(tmp_path)
    cs.append_tamper_evident_log(cfg, 8.6, "HIGH", "-", "x", alert={"id": "cs-lin-019"})
    ok, msg = cs.triage_alert(cfg, "1", "close", "undetermined", "evidence rotated out before review")
    assert ok and "undetermined" in msg
    assert cs.alert_states(cfg)[cs.all_alerts(cfg)[-1]["entry_digest"]]["verdict"] == "undetermined"


def test_close_rule_with_nothing_open_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    ok, msg = cs.close_rule_alerts(cfg_for(tmp_path), "cs-lin-040", "benign", "installer restart race, fixed")
    assert ok and "No open cs-lin-040 alert" in msg and "each recorded" not in msg


def test_vault_light_shows_roots_last_verification(tmp_path, monkeypatch):
    cfg = cfg_for(tmp_path)
    os.makedirs(cs.vault_paths(cfg)["dir"])
    state = os.path.join(cs.vault_paths(cfg)["dir"], "vault-verified.json")
    calls = iter([(0, "[VERIFIED] All 5 audit entries intact."), (3, "[UNVERIFIED] The vault key is root-only.")])
    monkeypatch.setattr(cs, "check_vault", lambda c: next(calls))
    now = time.time()
    first = [r for r in cs.doctor(cfg, runner=lambda c: "", now=now) if r[1] == "Audit vault"][0]
    assert first[0] == "OK" and json.load(open(state))["code"] == 0
    second = [r for r in cs.doctor(cfg, runner=lambda c: "", now=now + 3600) if r[1] == "Audit vault"][0]
    assert second[0] == "OK" and second[2].startswith("verified by root")


def test_old_root_verification_is_not_trusted(tmp_path, monkeypatch):
    cfg = cfg_for(tmp_path)
    os.makedirs(cs.vault_paths(cfg)["dir"])
    with open(os.path.join(cs.vault_paths(cfg)["dir"], "vault-verified.json"), "w") as f:
        json.dump({"ts": time.time() - 3 * 86400, "code": 0, "message": "ok"}, f)
    monkeypatch.setattr(cs, "check_vault", lambda c: (3, "[UNVERIFIED] The vault key is root-only."))
    res = [r for r in cs.doctor(cfg, runner=lambda c: "") if r[1] == "Audit vault"][0]
    assert res[0] == "WARN"


def test_a_removed_exception_stops_suppressing_at_once(tmp_path, monkeypatch):
    """The cache used the modification time alone; two writes within one clock tick share it."""
    path = tmp_path / "exceptions.json"
    monkeypatch.setattr(cs, "exceptions_path", lambda cfg: str(path))
    path.write_text(json.dumps({"exceptions": [{"id": "EXC-1"}]}))
    t = os.stat(path).st_mtime_ns
    assert [e["id"] for e in cs.load_exceptions({})] == ["EXC-1"]
    path.write_text(json.dumps({"exceptions": []}))
    os.utime(path, ns=(t, t))                       # same modification time, as within one tick
    assert cs.load_exceptions({}) == []
