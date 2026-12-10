"""Wazuh integration: generated rules stay in sync, are well-formed, and classify every test event as expected."""
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "integrations", "wazuh"))
import wazuh_rules as wr  # noqa: E402
import logtest  # noqa: E402

XML = os.path.join(ROOT, "integrations", "wazuh", "cybershield_rules.xml")
ENGINE_RULES = json.load(open(os.path.join(ROOT, "rules", "sigma_rules.json"), encoding="utf-8"))
TESTS = [json.loads(l) for l in open(os.path.join(ROOT, "integrations", "wazuh", "test_events.jsonl"), encoding="utf-8") if l.strip()]
WAZUH = ET.parse(XML).getroot()


def test_generated_xml_is_up_to_date():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "wazuh_rules.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_ids_are_unique_stable_and_cover_every_engine_rule():
    ids = [int(r.get("id")) for r in WAZUH.findall("rule")]
    assert len(ids) == len(set(ids)) and all(100000 <= i <= 120000 for i in ids)
    id_map = wr.load_id_map()
    assert {r["id"] for r in ENGINE_RULES} <= set(id_map)
    assert wr.assign_ids(ENGINE_RULES, dict(id_map)) == dict(sorted(id_map.items())), "existing ids must never move"


@pytest.mark.parametrize("cvss, level", [(6.0, 8), (6.5, 9), (7.5, 10), (8.0, 11), (8.8, 12), (9.0, 13), (1.0, 3), (10.0, 14)])
def test_level_mapping(cvss, level):
    assert wr.wazuh_level(cvss) == level


def test_v19_technique_is_mapped_for_wazuh_and_explained():
    text = open(XML, encoding="utf-8").read()
    assert "<id>T1070.001</id>" in text and "ATT&CK v19 T1685.005" in text and "<id>T1685.005</id>" not in text


def classify(event):
    """Reference for how Wazuh evaluates these rules: children (if_sid parent) win over the parent."""
    def field_ok(rule, name):
        f = rule.find(f"field[@name='{name}']")
        return f is not None and event.get(name) is not None and re.search(f.text, str(event[name]))
    parent = WAZUH.find(f"rule[@id='{wr.PARENT_ID}']")
    if field_ok(parent, "rule_id"):
        for rule in WAZUH.findall("rule"):
            if rule.findtext("if_sid") == str(wr.PARENT_ID) and field_ok(rule, "rule_id"):
                return int(rule.get("id"))
        return wr.PARENT_ID
    if field_ok(WAZUH.find(f"rule[@id='{wr.CONTAINMENT_ID}']"), "severity"):
        return wr.CONTAINMENT_ID
    for rid in (wr.REPORT_SEAL_ID, wr.HEARTBEAT_ID):
        if field_ok(WAZUH.find(f"rule[@id='{rid}']"), "severity"):
            return rid
    seal = WAZUH.find(f"rule[@id='{wr.VAULT_SEAL_ID}']")
    if field_ok(seal, "last_digest") and field_ok(seal, "fingerprint"):
        return wr.VAULT_SEAL_ID
    return None


@pytest.mark.parametrize("t", TESTS, ids=[t["note"][:40] for t in TESTS])
def test_events_classify_as_expected(t):
    assert classify(t["event"]) == t["expect"]


def test_test_events_cover_every_rule():
    expected = {t["expect"] for t in TESTS}
    assert {int(r.get("id")) for r in WAZUH.findall("rule")} <= expected


def test_logtest_output_parsing():
    sample = ("**Phase 1: Completed pre-decoding.\n**Phase 2: Completed decoding.\n\tname: 'json'\n"
              "**Phase 3: Completed filtering (rules).\n\tid: '100211'\n\tlevel: '9'\n\tdescription: 'CyberShield cs-lin-002'\n")
    assert logtest.fired_rule(sample) == 100211
    assert logtest.fired_rule("**Phase 2: Completed decoding.\n\tname: 'json'\n") is None
