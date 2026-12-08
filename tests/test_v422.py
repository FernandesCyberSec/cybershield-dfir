"""v4.22: response playbooks."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402


def test_every_linux_rule_has_a_playbook_with_phases():
    data = cs.load_playbooks()
    named = [r for p in data["playbooks"].values() for r in p["rules"]]
    assert len(named) == len(set(named))                                     # one playbook per rule
    for r in cs.load_sigma_rules("linux"):
        pid, pb = cs.playbook_for(r["id"], data)
        assert pb["steps"][0]["phase"] == "Preserve" and len(pb["steps"]) >= 3, r["id"]
        for s in pb["steps"]:
            assert s["phase"] in ("Preserve", "Analyse", "Contain", "Eradicate", "Recover") and s["cmd"] and s["why"]
    assert cs.playbook_for("cs-lin-999", data)[0] == "generic"


def test_commands_are_filled_from_the_alert_and_quoted():
    fim = {"id": "cs-lin-014", "details": "cybershield-fim: CREATED category=cron path=/etc/cron.d/evil job size=-->9"}
    assert cs.alert_values(fim)["path"] == "/etc/cron.d/evil"
    ssh = {"id": "cs-lin-003", "details": "sshd[1]: Failed password for invalid user admin from 185.220.101.42 port 54122 ssh2"}
    v = cs.alert_values(ssh)
    assert v["ip"] == "185.220.101.42" and v["user"] == "admin"
    useradd = {"id": "cs-lin-005", "details": "useradd[9]: new user: name=cs-lab-user, UID=1001, GID=1001"}
    assert cs.alert_values(useradd)["user"] == "cs-lab-user"
    audit = {"id": "cs-lin-024", "details": 'type=SYSCALL exe="/tmp/x y" key="cs_honeytoken"'}
    assert cs.alert_values(audit)["exe"] == "/tmp/x y"
    assert cs.fill_command("cat {path} {ip}", {"path": "/tmp/a; rm -rf /"}) == "cat '/tmp/a; rm -rf /' <IP>"
    text = cs.playbook_text(ssh)
    assert "sudo cybershield --block 185.220.101.42" in text and "[CHANGES]" in text and "never runs them" in text


def test_recording_steps(tmp_path, monkeypatch):
    os.makedirs(tmp_path / "v")
    cfg = {"vault_log": str(tmp_path / "v" / "a.log")}
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    cs.process_alert(cfg, {"id": "cs-lin-014", "cvss": 7.2, "severity": "HIGH", "title": "Cron Job Created or Modified",
                           "details": "cybershield-fim: CREATED category=cron path=/etc/cron.d/evil size=-->9"})
    alert = cs.all_alerts(cfg)[0]
    assert "between 1 and" in cs.record_response(cfg, "1", 99, "done")[1]
    assert cs.record_response(cfg, "1", 2, "maybe")[0] is False
    ok, msg = cs.record_response(cfg, "1", 5, "done", "moved to /root")
    assert ok and "Disable it, keeping a copy" in msg
    text = cs.playbook_text(alert, cfg)
    assert "5. CONTAIN: Disable it, keeping a copy [CHANGES]   ✓ done by" in text and ": moved to /root" in text
    assert f"--playbook {alert['entry_digest'][:12]} --step N" in text
    siem = [json.loads(l) for l in open(cs.vault_paths(cfg)["siem"])]
    assert any(r["severity"] == "RESPONSE" and r["rule_id"] is None for r in siem)
    assert cs.all_detections_report(cfg).count("RESPONSE") == 0
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert "needs root" in cs.record_response(cfg, "1", 2, "done")[1]
