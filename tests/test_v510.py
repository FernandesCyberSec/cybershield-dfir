"""v5.1: the analyst questions in the Learn tab and the lessons, levels with fading, think-first, and the risk report."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

SU = ("Dec  9 11:19:45 oem su: pam_unix(su-l:auth): authentication failure; logname=mint uid=1000 euid=0 tty=/dev/pts/1 "
      "ruser=mint rhost=  user=root")
WIPE = ('type=SYSCALL msg=audit(1796825000.100:7): arch=c000003e syscall=257 success=yes exit=3 auid=1000 uid=0 ses=3 '
        'comm="truncate" exe="/usr/bin/truncate" key="cs_logwipe" name="/var/log/auth.log"')


def text(blocks):
    return "\n".join(b[1] + ("\n" + b[2] if b[0] == "step" else "") for b in blocks)


def test_levels_show_more_questions_and_go_deeper():
    alert = {"id": "cs-lin-019", "evidence": WIPE, "entry_digest": "cd" * 32}
    beg = text(cs.learn_blocks(alert, level="beginner"))
    exp = text(cs.learn_blocks(alert, level="expert"))
    for q in ("WHAT ELSE COULD EXPLAIN IT?", "WHAT NOT TO DO?", "WHEN TO ESCALATE, AND TO WHOM?", "AFTER ACTION REVIEW",
              "EXPLAIN IT SIMPLY", "WRITE THE CASE NOTE", "HOW DO I PREVENT IT?"):
        assert q in beg and q in exp, q
    for q in ("WHERE IS THIS IN THE ATTACK CHAIN?", "HOW CONFIDENT AM I, AND WHY?", "WHAT WOULD A COURT ASK?", "WHAT CAN'T I SEE?"):
        assert q not in beg and q in exp, q
    assert "GO DEEPER (your level: beginner)" in beg and "cybershield --lesson cdcdcdcdcdcd --level expert" in beg
    assert "GO DEEPER" not in exp
    assert not cs.PLACEHOLDER_RE.search(exp)


def test_questions_sit_in_the_order_of_the_work():
    out = text(cs.learn_blocks({"id": "cs-lin-019", "evidence": WIPE, "entry_digest": "cd" * 32}, level="expert"))
    order = ["4. WHY DOES IT MATTER?", "WHERE IS THIS IN THE ATTACK CHAIN?", "WHAT ELSE COULD EXPLAIN IT?", "5. WHAT TO DO?",
             "WHAT NOT TO DO?", "6. THEN RESPOND, AND WHY", "AFTER ACTION REVIEW", "WHICH RISK DOES THIS ALERT TOUCH?"]
    pos = [out.index(h) for h in order]
    assert pos == sorted(pos)


def test_answers_come_from_this_alert():
    alert = {"id": "cs-lin-019", "evidence": WIPE, "entry_digest": "cd" * 32, "timestamp": "2026-12-10T09:00:00Z"}
    rule, card = cs._rule_by_id("cs-lin-019"), cs.load_learn()["cs-lin-019"]
    lesson = cs.load_academy()["lessons"]["cs-lin-019"]
    ans = cs.analyst_answers(alert, rule, card, lesson, "PT")
    assert "/var/log/auth.log" in ans["scope"][1] and "/usr/bin/truncate" in ans["scope"][1]
    assert "sha256sum -- '/var/log/auth.log'" in ans["first"][1]
    assert "CERT.PT" in ans["escalate"][0] and "national CSIRT" in cs.analyst_answers(alert, rule, card, lesson, "EU")["escalate"][0]
    assert "EXP-MAINT-LOGS" in ans["else"][0] and "TA0112" in ans["chain"][0]
    assert "RSK-RANSOMWARE" in ans["wrong"][0] and "cs-lin-037" in ans["earlier"][0]
    assert "--close cdcdcdcdcdcd" in ans["note"][1] and "2026-12-10T09:00:00Z" in ans["note"][0]
    assert ans["confidence"][0].startswith(("Low", "Medium", "High"))
    assert "art. 33" in ans["obligations"][0]


def test_confidence_and_history_use_the_queue(tmp_path):
    cfg = {"vault_log": str(tmp_path / "audit.log")}
    with open(tmp_path / "cybershield-alerts.jsonl", "w") as f:
        for i in range(5):
            f.write(json.dumps({"id": "cs-lin-019", "entry_digest": f"d{i}", "timestamp": "2026-12-09T10:00:00Z"}) + "\n")
    with open(cs.triage_path(cfg), "w") as f:
        for i in range(5):
            f.write(json.dumps({"target": f"d{i}", "rule_id": "cs-lin-019", "action": "close", "verdict": "benign",
                                "note": "moving logs to the encrypted volume"}) + "\n")
    rule, card = cs._rule_by_id("cs-lin-019"), cs.load_learn()["cs-lin-019"]
    ans = cs.analyst_answers({"id": "cs-lin-019", "evidence": WIPE}, rule, card, None, "EU", cfg)
    assert "5 alert(s)" in ans["before"][0] and "5 benign" in ans["before"][0] and "look for what is different" in ans["before"][0]
    assert "100% of the closed alerts" in ans["confidence"][0]
    assert cs.learn_level(cfg, prog={"lessons": {}}) == "practitioner"          # 5 cases closed with a note
    assert cs.learn_level(cfg, prog={"lessons": {}, "level": "expert"}) == "expert"
    assert cs.learn_level(None, prog={"lessons": {}}, triage=[]) == "beginner"
    assert cs.closed_cases("cs-lin-019", cfg) == 5


def test_fading_hides_commands_at_expert():
    alert = {"id": "cs-lin-011", "evidence": SU, "entry_digest": "ab" * 32}
    exp = cs.learn_blocks(alert, level="expert")
    inv = [b for b in exp if b[0] == "card" and b[1].startswith("Step ")]
    assert inv and all("Command hidden at your level (expert)" in b[1] for b in inv)
    assert not [b for b in exp if b[0] == "step" and b[1].startswith("Step ")]
    beg = cs.learn_blocks(alert, level="beginner")
    assert [b for b in beg if b[0] == "step" and b[1].startswith("Step ")]


def test_settings_saved_and_validated(tmp_path):
    p = str(tmp_path / "progress.json")
    assert cs.set_learn_setting("level", "expert", p)[0] and cs.load_progress(p)["level"] == "expert"
    assert cs.set_learn_setting("level", "auto", p)[0] and "level" not in cs.load_progress(p)
    assert not cs.set_learn_setting("level", "guru", p)[0]
    ok, msg = cs.set_learn_setting("think", "on", p)
    assert ok and cs.load_progress(p)["think_first"] is True and "Nothing is scored" in msg
    assert not cs.set_learn_setting("think", "maybe", p)[0]


def test_every_playbook_says_what_not_to_do():
    for name, pb in cs.load_playbooks()["playbooks"].items():
        assert len(pb.get("dont", [])) >= 2 and all(d.startswith("Do not") for d in pb["dont"]), name


def test_lesson_text_has_the_questions_at_the_chosen_level():
    t = cs.lesson_text("cs-lin-019", level="expert")
    assert "QUESTIONS AN ANALYST ASKS (level expert; answered from the rule)" in t and "WHAT WOULD A COURT ASK?" in t
    b = cs.lesson_text("cs-lin-019", level="beginner")
    assert "Go deeper" in b and "WHAT WOULD A COURT ASK?" not in b and "digest the" not in t


# ---------------------------------------------------------------- risk report

def test_risk_report_pdf_has_every_section(tmp_path, monkeypatch):
    pytest.importorskip("reportlab")
    monkeypatch.setattr(cs, "risk_history_path", lambda user=None: str(tmp_path / "h.jsonl"))
    monkeypatch.setattr(cs, "control_tests_path", lambda user=None: str(tmp_path / "t.jsonl"))
    data = cs.load_controls()
    res = [(c, "PASS" if i % 2 else "FAIL", f"evidence {c['id']}") for i, c in enumerate(data["controls"])]
    rows = cs.risk_register(res, {"cs-lin-037": (2, 0)}, data)
    cfg = {"vault_log": str(tmp_path / "v" / "audit.log"), "evidence_dir": str(tmp_path / "ev")}
    prof = {"appetite": "Low", "treatments": {"RSK-ACCOUNT": {"option": "mitigate", "owner": "mint", "decided": "2026-12-10",
                                                              "reason": "two-factor on e-mail and bank", "due": "2027-01-15"}}}
    out = cs.risk_report_pdf(cfg, res, rows, prof, now=cs._utc_epoch("2026-12-10T10:00:00Z"))
    assert out.endswith("SOC-Reports/RISK-REPORT-20261210T100000Z.pdf") and open(out, "rb").read(5) == b"%PDF-"
    txt = os.popen(f"pdftotext -layout '{out}' - 2>/dev/null").read()
    if txt:                                                     # pdftotext available: check the content
        for part in ("Executive summary", "Heat map", "Risk register", "Treatment plan", "Key risk indicators",
                     "Controls and their evidence", "Method and limits", "two-factor on e-mail and bank", "CTL-BACKUP", "sha256"):
            assert part in txt, part


def test_export_writes_sidecar_and_says_how_to_seal(tmp_path, monkeypatch):
    pytest.importorskip("reportlab")
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cs, "risk_history_path", lambda user=None: str(tmp_path / "h.jsonl"))
    monkeypatch.setattr(cs, "control_tests_path", lambda user=None: str(tmp_path / "t.jsonl"))
    monkeypatch.setattr(cs, "load_risk_profile", lambda path=None: {})
    data = cs.load_controls()
    res = [(c, "FAIL", "x") for c in data["controls"]]
    cfg = {"vault_log": str(tmp_path / "audit.log")}
    ok, msg = cs.export_risk_report(cfg, str(tmp_path / "r.pdf"), res, cs.risk_register(res, {}, data))
    assert ok and os.path.exists(tmp_path / "r.pdf.sha256") and "sudo cybershield --seal-report" in msg


def test_report_refused_on_an_unmounted_evidence_volume(tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "evidence_dir_problem", lambda p, ismount=None: "the volume is not mounted")
    data = cs.load_controls()
    res = [(c, "FAIL", "x") for c in data["controls"]]
    ok, msg = cs.export_risk_report({"evidence_dir": "/media/veracrypt9/x"}, None, res, cs.risk_register(res, {}, data))
    assert not ok and "not mounted" in msg


# ---------------------------------------------------------------- standards behind the risk questions (v5.1.2)

def test_every_risk_question_names_its_clauses_and_they_resolve():
    table = cs.load_references()
    for ids in list(cs.RISK_QUESTION_REFS.values()) + [ids for _, ids, _ in cs.RISK_PROCESS]:
        assert ids and all(r in table["refs"] for r in ids), ids
    data = cs.load_controls()
    res = [(c, "PASS", "x") for c in data["controls"]]
    rows = cs.risk_register(res, {}, data)
    for sc, r in rows:
        for q, a in cs.scenario_qa(sc, r, res, {}, [], data):
            assert "Standards:" in a, q
    qa = dict(cs.scenario_qa(rows[0][0], rows[0][1], res, {}, [], data))
    assert "ISO/IEC 27001:2022 6.1.2 d) 2) — Assess the realistic likelihood" in qa["Why this likelihood?"]
    assert "ISO/IEC 27005:2022 8.6.3 — Acceptance of the residual information security risks" in qa["Who owns it, and when is it reviewed?"]
    cqa = dict(cs.control_qa(data["controls"][0], "PASS", "x", data, {}))
    assert "ISO/IEC 27001:2022 9.1" in cqa["Does it actually work?"]


def test_risk_standards_text_covers_the_whole_process():
    t = cs.risk_standards_text()
    for part in ("CONTEXT AND RISK CRITERIA", "RISK IDENTIFICATION", "RISK ANALYSIS", "RISK EVALUATION", "RISK TREATMENT",
                 "APPROVAL AND ACCEPTANCE", "MONITORING AND REVIEW", "RECORDING AND REPORTING", "ISO 31000:2018 6.5.2",
                 "ISO/IEC 27001:2022 6.1.3 f)", "NIST SP 800-30r1 Task 2-4", "NIST CSF 2.0 GV.RM-02", "not compliance", "SOURCES"):
        assert part in t, part
