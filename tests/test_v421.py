"""v4.21: time-limited detection exceptions, recorded in the vault."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

NOW = 1_800_000_000
LINE = "2026-12-08T10:00:00Z oem cybershield-fim: CREATED category=cron path=/etc/cron.d/backup-nas size=-->40 owner=root"


def _cfg(tmp_path):
    os.makedirs(tmp_path / "v", exist_ok=True)
    return {"vault_log": str(tmp_path / "v" / "a.log"), "exceptions_file": str(tmp_path / "exceptions.json")}


def _alert():
    return {"id": "cs-lin-014", "cvss": 7.2, "severity": "HIGH", "title": "Cron Job Created or Modified", "details": LINE}


def test_exception_records_but_does_not_queue(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    ok, msg = cs.add_exception(cfg, "cs-lin-014", "/etc/cron.d/backup-nas", "NAS backup job installed by IT, ticket 42",
                               days=30, now=NOW)
    assert ok and "until 2027-02-14T08:00:00Z (30 days)" in msg and "--unexcept EXC-" in msg
    exc = cs.load_exceptions(cfg)[0]
    assert exc["by"] and exc["created"] == "2027-01-15T08:00:00Z" and exc["expires"] == "2027-02-14T08:00:00Z"
    assert cs.matching_exception(cfg, _alert(), now=NOW + 60)["id"] == exc["id"]
    other = dict(_alert(), details=LINE.replace("backup-nas", "evil"))
    assert cs.matching_exception(cfg, other, now=NOW + 60) is None                # only the text it names
    assert cs.matching_exception(cfg, dict(_alert(), id="cs-lin-015"), now=NOW + 60) is None
    assert cs.matching_exception(cfg, _alert(), now=NOW + 31 * 86400) is None    # expired: queued again

    monkeypatch.setattr(cs, "matching_exception", lambda c, a, now=None: exc)
    cs.process_alert(cfg, _alert())
    paths = cs.vault_paths(cfg)
    assert not os.path.exists(paths["alerts"]) or "cs-lin-014" not in open(paths["alerts"]).read()
    siem = [json.loads(l) for l in open(paths["siem"])]
    det = [r for r in siem if r["rule_id"] == "cs-lin-014"][0]
    assert f"[excepted by {exc['id']} until" in det["title"]                     # still evidence, marked
    vault = open(cfg["vault_log"]).read()
    assert f"Exception {exc['id']} added: cs-lin-014" in vault and "exceptions.json SHA256:" in vault


def test_exception_rules(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert "needs root" in cs.add_exception(cfg, "cs-lin-014", "/etc/cron.d/x", "reason long enough")[1]
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert "Unknown rule" in cs.add_exception(cfg, "cs-lin-999", "/etc/cron.d/x", "reason long enough")[1]
    assert "never covers a whole rule" in cs.add_exception(cfg, "cs-lin-014", "", "reason long enough")[1]
    assert "--reason" in cs.add_exception(cfg, "cs-lin-014", "/etc/cron.d/x", "short")[1]
    assert "between 1 and 90" in cs.add_exception(cfg, "cs-lin-014", "/etc/cron.d/x", "reason long enough", days=365)[1]
    assert cs.add_exception(cfg, "cs-lin-014", "/etc/cron.d/x", "reason long enough", now=NOW)[0]
    assert "already covers" in cs.add_exception(cfg, "cs-lin-014", "/etc/cron.d/x", "reason long enough", now=NOW + 5)[1]


def test_remove_report_and_doctor(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    cs.add_exception(cfg, "cs-lin-014", "/etc/cron.d/backup-nas", "NAS backup job installed by IT", days=5, now=NOW)
    eid = cs.load_exceptions(cfg)[0]["id"]
    st, name, detail = cs.exceptions_check(cfg, now=NOW + 60)
    assert (st, name) == ("WARN", "Detection exceptions") and eid in detail             # expires within 7 days
    assert "REVIEW SOON" in cs.exceptions_report(cfg, now=NOW + 60)
    ok, msg = cs.remove_exception(cfg, eid, "NAS replaced, job removed", now=NOW + 120)
    assert ok and "queued again" in msg
    assert cs.matching_exception(cfg, _alert(), now=NOW + 180) is None
    report = cs.exceptions_report(cfg, now=NOW + 180)
    assert "REMOVED" in report and "NAS replaced" in report                         # history is kept
    assert cs.remove_exception(cfg, eid, "again and again", now=NOW + 200)[0] is False
    assert cs.exceptions_check(cfg, now=NOW + 200)[0] == "OK"
    with open(cfg["exceptions_file"], "a") as f:                                     # edited by hand: the vault disagrees
        f.write(" ")
    st, _, detail = cs.exceptions_check(cfg, now=NOW + 200)
    assert st == "FAIL" and "edited outside" in detail


def test_closing_a_false_positive_suggests_an_exception(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    cs.process_alert(cfg, _alert())
    ok, msg = cs.triage_alert(cfg, "1", "close", "fp", "backup job")
    assert ok and "sudo cybershield --except cs-lin-014 --match" in msg
    assert "No detection exceptions" in cs.exceptions_report({"exceptions_file": str(tmp_path / "none.json")})
