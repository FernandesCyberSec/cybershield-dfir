"""Top N and ATT&CK actor hypotheses (v4.15, v4.16)."""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

GROUPS = os.path.join(os.path.dirname(__file__), "..", "integrations", "attack", "attack_groups.json")
DATA = {"attack_version": "test", "actors": [
    {"id": "G1", "name": "Rare-technique group", "kind": "group", "url": "u1", "techniques": ["T1699", "T1222.002", "T1082"]},
    {"id": "G2", "name": "Common-technique group", "kind": "group", "url": "u2", "techniques": ["T1082", "T1105", "T1102"]},
    {"id": "G3", "name": "Parent only", "kind": "campaign", "url": "u3", "techniques": ["T1098", "T1082"]},
] + [{"id": f"F{i}", "name": "filler", "kind": "group", "url": "", "techniques": ["T1082", "T1105"]} for i in range(20)]}


def _siem(tmp_path, rows, now):
    cfg = {"vault_log": str(tmp_path / "a.log"), "lang": "EN"}
    with open(tmp_path / "cybershield-siem.jsonl", "w") as f:
        for i, (rid, cvss, mitre, age_h) in enumerate(rows):
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - age_h * 3600))
            f.write(json.dumps({"timestamp": ts, "rule_id": rid, "cvss": cvss, "severity": "X", "mitre": mitre,
                                "title": rid, "entry_digest": f"d{i}"}) + "\n")
        f.write(json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "severity": "HEARTBEAT"}) + "\n")
    return cfg


def test_rare_techniques_weigh_more_than_common_ones():
    weights, hyps = cs.actor_hypotheses(["T1699", "T1222.002", "T1082", "T1105"], DATA)
    assert weights["T1699"]["weight"] > weights["T1082"]["weight"]
    assert hyps[0]["id"] == "G1" and hyps[0]["matched"] == ["T1082", "T1222.002", "T1699"]
    assert all(h["score"] <= 1 for h in hyps)


def test_needs_three_techniques_and_two_matches():
    assert cs.actor_hypotheses(["T1082", "T1105"], DATA)[1] == []
    _, hyps = cs.actor_hypotheses(["T1098.004", "T1082", "T1699"], DATA)
    g3 = next(h for h in hyps if h["id"] == "G3")
    assert "T1098.004" in g3["matched"]                    # sub-technique observed, parent documented: half weight
    assert all(len(h["matched"]) >= 2 for h in hyps)


def test_top_report_and_window(tmp_path):
    now = time.time()
    cfg = _siem(tmp_path, [("cs-lin-001", 6.0, "T1548.003", 1), ("cs-lin-024", 8.4, "T1552.001", 2),
                           ("cs-lin-016", 9.1, "T1574.006", 30), ("cs-lin-013", 7.8, "T1098.004", 3)], now)
    text = cs.top_report(cfg, 2, 24, now=now)
    lines = text.splitlines()
    assert "cs-lin-024" in lines[1] and "cs-lin-013" in lines[2] and "cs-lin-016" not in text   # 30 h ago: outside
    assert "cs-lin-016" in cs.top_report(cfg, 5, 48, now=now)
    assert "No detections" in cs.top_report(cfg, 5, 0.1, now=now - 10 * 86400)


def test_actor_report_explains_and_warns(tmp_path):
    now = time.time()
    cfg = _siem(tmp_path, [("a", 5, "T1699 x", 1), ("b", 5, "T1222.002 x", 1), ("c", 5, "T1082 x", 1), ("d", 5, "- x", 1)], now)
    text = cs.actors_report(cfg, 24, now=now, data=DATA)
    assert "do not prove who attacked" in text and "Why these groups?" in text and "Rare-technique group" in text
    cfg["lang"] = "PT"                                     # an old setting: still English
    assert cs.actors_report(cfg, 24, now=now, data=DATA) == text
    few = _siem(tmp_path, [("a", 5, "T1082 x", 1)], now)
    assert "at least 3 are needed" in cs.actors_report(few, 24, now=now, data=DATA)


def test_bundled_groups_file_is_current_attack():
    data = json.load(open(GROUPS, encoding="utf-8"))
    assert data["attack_version"].startswith("20") and len(data["actors"]) > 200
    ids = {a["id"] for a in data["actors"]}
    assert {"G0139", "C0062", "C0064"} <= ids and "trademark" in data["notice"]
    assert all(a["techniques"] and a["url"].startswith("https://attack.mitre.org/") for a in data["actors"])


def _siem_at(tmp_path, rows, now):
    """rows: (rule, cvss, mitre, seconds ago)."""
    cfg = {"vault_log": str(tmp_path / "a.log"), "lang": "EN"}
    with open(tmp_path / "cybershield-siem.jsonl", "w") as f:
        for i, (rid, cvss, mitre, ago) in enumerate(rows):
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - ago))
            f.write(json.dumps({"timestamp": ts, "host": "oem", "rule_id": rid, "cvss": cvss, "severity": "X", "mitre": mitre,
                                "title": rid, "entry_digest": f"d{i}"}) + "\n")
    return cfg


def test_top_aggregates_repeats_in_the_same_second(tmp_path):
    now = time.time()
    cfg = _siem_at(tmp_path, [("cs-lin-019", 8.6, "T1685.006", 60)] * 6 + [("cs-lin-021", 8.0, "T1685", 60)] * 4
                   + [("cs-lin-019", 8.6, "T1685.006", 30)], now)
    text = cs.top_report(cfg, 10, 0.15, now=now)
    lines = text.split("\n\n")[0].splitlines()             # the rows; a legend follows a blank line
    assert "0.15 h" in lines[0] and "0.15.0" not in lines[0]
    assert len(lines) == 4                                   # 019 ×6, 019 once (another second), 021 ×4
    assert "×6" in text and "×4" in text and sum("cs-lin-019" in l for l in lines) == 2
    assert "24 h" in cs.top_report(cfg, 3, 24.0, now=now).splitlines()[0]
    cfg["lang"] = "PT"                                     # an old setting: still English
    en = cs.top_report(cfg, 3, 24, now=now)
    assert en.startswith("Top 3 detections of the last 24 h") and " not queued " in en   # nothing in the queue here


def test_hypotheses_are_per_activity_not_per_day(tmp_path):
    now = time.time()
    # Two unrelated activities 3 h apart: each with 2 techniques. A whole-day view would see 4 and compare them.
    cfg = _siem_at(tmp_path, [("a", 5, "T1699 x", 4 * 3600), ("b", 5, "T1222.002 x", 4 * 3600 - 60),
                              ("c", 5, "T1082 x", 600), ("d", 5, "T1105 x", 300)], now)
    clusters = cs.activity_clusters(cs.recent_detections(cfg, 24, now))
    assert [len(c["techniques"]) for c in clusters] == [2, 2] and clusters[0]["techniques"] == ["T1082", "T1105"]
    text = cs.actors_report(cfg, 24, now=now, data=DATA)
    assert "at least 3 are needed" in text and "Rare-technique group" not in text and "too few to compare" in text
    # One activity with 3 techniques within 30-min gaps (chained): compared.
    cfg = _siem_at(tmp_path, [("a", 5, "T1699 x", 3000), ("b", 5, "T1222.002 x", 1500), ("c", 5, "T1082 x", 60)], now)
    text = cs.actors_report(cfg, 24, now=now, data=DATA)
    act = cs.activity_clusters(cs.recent_detections(cfg, 24, now))[0]["id"]
    assert act.startswith("ACT-") and f"Activity {act}" in text and "Rare-technique group" in text
    assert "not found" in cs.actors_report(cfg, 24, now=now, data=DATA, activity="ACT-19700101-0000")


def test_navigator_layer_of_an_activity(tmp_path):
    now = time.time()
    cfg = _siem_at(tmp_path, [("a", 5, "T1699 x", 300), ("b", 5, "T1222.002 x", 200), ("c", 5, "T1082 x", 100)], now)
    out = tmp_path / "layer.json"
    ok, msg = cs.write_activity_layer(cfg, str(out), 24, now=now, data=DATA)
    layer = json.load(open(out))
    assert ok and "attack-navigator" in msg and layer["versions"]["layer"] == "4.5" and layer["domain"] == "enterprise-attack"
    red = {t["techniqueID"] for t in layer["techniques"] if t["color"] == "#d32f2f"}
    assert red == {"T1699", "T1222.002", "T1082"} and "not attribution" in layer["description"].lower().replace("hypotheses, ", "")
    assert not any(t["techniqueID"] in red and t["color"] != "#d32f2f" for t in layer["techniques"])
    empty = _siem_at(tmp_path, [], now)
    assert cs.write_activity_layer(empty, str(out), 24, now=now, data=DATA)[0] is False
