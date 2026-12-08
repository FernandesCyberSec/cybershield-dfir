"""Popup threshold chosen from the console or the CLI (v4.12.1)."""
import json
import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)             # the CLI runs as root; CI runs the tests as a normal user
    conf = tmp_path / "config.json"
    conf.write_text(json.dumps({"lang": "PT", "min_cvss": 7.0, "auto_open_min_cvss": 7.5, "report_org": "Lab"}))
    os.chmod(conf, 0o644)
    cfg = {"vault_log": str(tmp_path / "vault" / "cybershield-audit.log"), "min_cvss": 7.0}
    os.makedirs(tmp_path / "vault")
    return conf, cfg


@pytest.mark.parametrize("value,expected", [("9", 9.0), ("4,0", 4.0), ("off", None), ("OFF", None), ("0.1", 0.1)])
def test_parse(value, expected):
    assert cs.parse_auto_open(value) == expected


@pytest.mark.parametrize("value", ["11", "-1", "abc"])
def test_parse_rejects(value):
    with pytest.raises(ValueError):
        cs.parse_auto_open(value)


def test_set_keeps_other_settings_mode_and_records_in_the_vault(setup, monkeypatch):
    conf, cfg = setup
    monkeypatch.setenv("SUDO_USER", "mint")
    ok, msg = cs.set_auto_open(cfg, "9", str(conf))
    data = json.loads(conf.read_text())
    assert ok and data["auto_open_min_cvss"] == 9.0 and data["report_org"] == "Lab" and data["lang"] == "PT"
    assert stat.S_IMODE(os.stat(conf).st_mode) == 0o644 and not os.path.exists(str(conf) + ".tmp")
    assert ">= 9.0 (was 7.5)" in msg
    vault = open(cfg["vault_log"], encoding="utf-8").read()
    assert "[CONFIG]" in vault and "Popup threshold changed from 7.5 to 9.0 by mint" in vault
    assert cs.check_vault(cfg)[0] == 0
    siem = [json.loads(l) for l in open(os.path.join(os.path.dirname(cfg["vault_log"]), "cybershield-siem.jsonl"))]
    assert siem[-1]["severity"] == "CONFIG" and siem[-1]["rule_id"] is None          # never re-triggers a Wazuh rule
    assert not os.path.exists(cs.vault_paths(cfg)["alerts"])                          # not queued as an alert
    assert cs.auto_open_threshold(cs.load_config(str(conf))) == 9.0


def test_off_and_below_the_queue_threshold_warns(setup):
    conf, cfg = setup
    ok, msg = cs.set_auto_open(cfg, "off", str(conf))
    assert ok and json.loads(conf.read_text())["auto_open_min_cvss"] is None and "no longer opens" in msg
    ok, msg = cs.set_auto_open(cfg, "4", str(conf))
    assert ok and "[NOTE] Only alerts with score >= 7.0 are queued" in msg


def test_invalid_value_changes_nothing(setup):
    conf, cfg = setup
    before = conf.read_text()
    ok, msg = cs.set_auto_open(cfg, "12", str(conf))
    assert not ok and conf.read_text() == before and not os.path.exists(cfg["vault_log"])


def test_needs_root(setup, monkeypatch):
    conf, cfg = setup
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    ok, msg = cs.set_auto_open(cfg, "9", str(conf))
    assert not ok and "root" in msg


def test_presets_are_the_cvss_band_floors():
    floors = sorted(b[0] for b in cs.SEVERITY_BANDS if b[0] > 0)
    assert sorted(v for v in cs.AUTO_OPEN_PRESETS if v is not None) == floors
    for lang in ("EN", "PT"):
        assert set(cs.UI[lang]["popup_choices"]) == set(cs.AUTO_OPEN_PRESETS)
