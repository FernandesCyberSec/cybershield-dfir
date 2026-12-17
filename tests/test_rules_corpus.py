"""Detection quality: every labelled sample must produce exactly the expected rule (or none).

The Windows part re-implements the PowerShell matcher (Test-CsRuleKeywords / Test-CsFieldCondition) as a
reference, so rule logic is checked on every platform; tests/test_windows.ps1 runs the same corpus on Windows.
"""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
from linux import cybershield_linux as cs  # noqa: E402
import sigma_compile as sc  # noqa: E402

RULES = os.path.join(ROOT, "rules", "sigma_rules.json")


def samples(name):
    with open(os.path.join(ROOT, "tests", "samples", name), encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


LINUX = samples("linux_logs.jsonl")
WINDOWS = samples("windows_events.jsonl")


@pytest.mark.parametrize("sample", LINUX, ids=[s["note"][:50] for s in LINUX])
def test_linux_corpus(sample):
    rules = cs.load_sigma_rules("linux", [RULES])
    hit = cs.evaluate_sigma_line(sample["line"], rules, sample["source"])
    assert (hit["id"] if hit else None) == sample["expect"], sample["note"]


def windows_match(rule, event_id, fields, message, channel="Security"):
    """Reference implementation of the Windows engine's matcher (keep in sync with cybershield_win.ps1)."""
    if rule.get("logsource", "Security") != channel or int(rule.get("event_id", -1)) != event_id:
        return False
    low_msg, low_fields = message.lower(), {k.lower(): str(v) for k, v in fields.items()}
    for group in rule.get("keyword_groups") or []:
        if not any(k.lower() in low_msg for k in group):
            return False
    if any(k.lower() in low_msg for k in rule.get("keywords_exclude") or []):
        return False
    ops = {"equals": lambda v, w: v == w, "contains": lambda v, w: w in v,
           "startswith": lambda v, w: v.startswith(w), "endswith": lambda v, w: v.endswith(w)}
    for sel in rule.get("field_selections") or []:
        matched = True
        for c in sel["conditions"]:
            value = low_fields.get(c["field"].lower())
            if value is None or not any(ops[c["op"]](value.lower(), str(w).lower()) for w in c["values"]):
                matched = False
                break
        if bool(sel.get("negate")) == matched:
            return False
    return True


@pytest.mark.parametrize("sample", WINDOWS, ids=[s["note"][:50] for s in WINDOWS])
def test_windows_corpus(sample):
    rules = [r for r in json.load(open(RULES, encoding="utf-8")) if r["platform"] == "windows"]
    matches = [r for r in rules if windows_match(r, sample["event_id"], sample["fields"], sample["message"],
                                                  sample.get("channel", "Security"))]
    hit = max(matches, key=lambda r: float(r["cvss"]))["id"] if matches else None  # most severe wins, as in the engine
    assert hit == sample["expect"], sample["note"]


def test_corpus_covers_every_rule_with_positive_and_negative_samples():
    rules = json.load(open(RULES, encoding="utf-8"))
    expected = {s["expect"] for s in LINUX + WINDOWS}
    # Escalation rules (correlation_of) fire on a count, not on one line: tests/test_security.py checks them.
    assert {r["id"] for r in rules if not r.get("correlation_of")} <= expected, "each rule needs at least one positive sample"
    assert None in {s["expect"] for s in LINUX} and None in {s["expect"] for s in WINDOWS}


def test_brute_force_correlation_end_to_end():
    """Four failures from one IP stay silent; the fifth raises one alert; another IP keeps its own count."""
    rules = cs.load_sigma_rules("linux", [RULES])
    now = [0.0]
    c = cs.AlertCorrelator(clock=lambda: now[0])
    fired = []
    for i, ip in enumerate(["185.220.101.42"] * 4 + ["198.51.100.7"] + ["185.220.101.42"]):
        now[0] = float(i)
        line = f"Dec  3 11:45:0{i} oem sshd[1234]: Failed password for root from {ip} port 5{i} ssh2"
        al = c.submit(cs.evaluate_sigma_line(line, rules, "/var/log/auth.log"))
        if al:
            fired.append(al)
    assert len(fired) == 1 and "185.220.101.42" in fired[0]["details"] and fired[0]["occurrences"] == 5


# ---------------------------------------------------------------- compiler

def test_committed_json_is_up_to_date():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "sigma_compile.py"), "--check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def write_rule(tmp_path, body, name="rule.yml"):
    (tmp_path / name).write_text(body)
    return str(tmp_path)


BASE = """title: T
id: 00000000-0000-0000-0000-000000000001
logsource:
    product: linux
    service: auth
level: medium
cybershield:
    id: cs-test
    cvss: 5.0
    references: [ISO27001-A.8.16]
"""


@pytest.mark.parametrize("detection, message", [
    ("detection:\n    a: ['x']\n    b: ['y']\n    condition: a or b\n", "unsupported condition"),
    ("detection:\n    a: ['x*']\n    condition: a\n", "wildcard"),
    ("detection:\n    a: ['x']\n    condition: not a\n", "positive identifier"),
    ("detection:\n    a: ['x']\n    condition: 1 of a*\n", "only supported negated"),
    ("detection:\n    a:\n        Image|re: 'x'\n    condition: a\n", "only supported for windows"),
])
def test_compiler_rejects_what_engines_cannot_evaluate(tmp_path, detection, message):
    with pytest.raises(sc.CompileError, match=message):
        sc.compile_rules(write_rule(tmp_path, BASE + detection))


def test_compiler_escapes_and_unknown_logsource(tmp_path):
    rules = sc.compile_rules(write_rule(tmp_path, BASE + "detection:\n    a: ['lit\\*eral']\n    condition: a\n"))
    assert rules[0]["keyword_groups"] == [["lit*eral"]]
    bad = BASE.replace("service: auth", "service: kernel") + "detection:\n    a: ['x']\n    condition: a\n"
    with pytest.raises(sc.CompileError, match="unsupported logsource"):
        sc.compile_rules(write_rule(tmp_path, bad))


def test_compiler_requires_known_references(tmp_path):
    good = sc.compile_rules(write_rule(tmp_path, BASE + "detection:\n    a: ['x']\n    condition: a\n"))
    assert good[0]["refs"] == ["ISO27001-A.8.16"] and good[0]["compliance"] == "ISO/IEC 27001:2022 A.8.16"
    bad = BASE.replace("[ISO27001-A.8.16]", "[NIS2-99]") + "detection:\n    a: ['x']\n    condition: a\n"
    with pytest.raises(sc.CompileError, match="unknown reference"):
        sc.compile_rules(write_rule(tmp_path, bad))
    none = BASE.replace("    references: [ISO27001-A.8.16]\n", "") + "detection:\n    a: ['x']\n    condition: a\n"
    with pytest.raises(sc.CompileError, match="missing cybershield.references"):
        sc.compile_rules(write_rule(tmp_path, none))
