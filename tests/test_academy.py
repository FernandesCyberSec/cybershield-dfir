"""v4.23: CyberShield Academy. Teaching content is checked against the real engine, so it cannot drift from it."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

DATA = cs.load_academy()
RULES = {r["id"]: r for r in cs.load_sigma_rules("linux")}


def test_every_linux_rule_is_in_exactly_one_module():
    placed = [r for m in DATA["modules"] for r in m["lessons"]]
    assert sorted(placed) == sorted(RULES) and len(placed) == len(set(placed))
    ids = {m["id"] for m in DATA["modules"]}
    for m in DATA["modules"]:
        assert set(m["prerequisites"]) <= ids and m["objectives"] and m["concept"]
    terms = {t["term"] for t in cs.load_glossary()}
    for m in DATA["modules"]:
        assert set(m.get("terms", [])) <= terms, m["id"]


@pytest.mark.parametrize("rid", sorted(DATA["lessons"]))
def test_lesson_sample_line_triggers_its_rule(rid):
    """The annotated example must be a line the engine really detects with that rule."""
    rule = RULES[rid]
    sample = DATA["lessons"][rid]["sample"]
    assert cs.rule_matches(rule, sample, rule["logsource"]), rid
    if not rule.get("threshold"):
        hit = cs.evaluate_sigma_line(sample, [rule], rule["logsource"])
        assert hit and hit["id"] == rid


@pytest.mark.parametrize("rid", sorted(DATA["lessons"]))
def test_lesson_structure(rid):
    lesson = DATA["lessons"][rid]
    assert len(lesson["objectives"]) >= 1 and len(lesson["concept"]) > 200
    assert len(lesson["walkthrough"]) >= 2 and lesson["benign"] and lesson["malicious"] and "quiz" not in lesson
    for w in lesson["walkthrough"]:
        assert w["cmd"] and w["expect"] and len(w["interpret"]) > 20
    for k, _ in lesson["fields"]:
        head = k.split("=")[0].split("/")[0].split(" ")[0]
        assert head in lesson["sample"], (rid, k)            # every annotated field is in the sample line


def test_lesson_and_card_texts():
    text = cs.lesson_text("cs-lin-019", "PT")
    for part in ("OBJECTIVES", "HOW THE RULE DECIDES", "READING THE LOG LINE", "INVESTIGATION, STEP BY STEP",
                 "Example output:", "BENIGN OR MALICIOUS?", "cybershield --playbook cs-lin-019", "pacct", "not part of the evidence"):
        assert part in text, part
    no_lesson = dict(DATA, lessons={})
    card = cs.lesson_text("cs-lin-004", data=no_lesson)
    assert "full lesson" in card and "WHAT IT MEANS" in card and "HOW THE RULE DECIDES" in card
    assert "5 times within 60 s" in cs.lesson_text("cs-lin-003")
    assert cs.lesson_text("cs-lin-999").startswith("No rule")


def test_lesson_applied_to_a_real_alert():
    """The lesson quotes the alert's own line, explains its real values and adapts the commands to its path."""
    real = ("2026-12-09T09:12:44.101Z oem cybershield-fim: CREATED category=cron path=/etc/cron.d/backup-nas size=-->40 "
            "sha256=-->a1b2c3d4e5f6 owner=root mode=0644 readable=yes context=package-script")
    text = cs.lesson_text("cs-lin-014", alert={"id": "cs-lin-014", "details": real})
    assert "YOUR EVIDENCE" in text and real in text
    assert "-> context=package-script" in text and "-> path=/etc/cron.d/backup-nas" in text
    assert "$ sudo cat /etc/cron.d/backup-nas" in text and "cs-lab" not in text.split("INVESTIGATION")[1].split("Example output")[0]
    assert "yours will differ" in text and "quiz" not in text.lower()


def test_progress(tmp_path):
    prog = str(tmp_path / "p.json")
    cs.mark_progress("cs-lin-014", "read", "2026-12-09T10:00:00Z", prog)
    over = cs.academy_text(prog=cs.load_progress(prog))
    total = sum(len(m['lessons']) for m in DATA['modules'])
    assert "1/6 read, 0 labs" in over and f"Full lessons: {len(DATA['lessons'])} of {total}" in over and "quiz" not in over.lower()
    mod = cs.academy_text("m4", prog=cs.load_progress(prog))
    assert "cs-lin-014  Cron Job Created or Modified  [read]" in mod and "KEY TERMS" in mod and "--lesson ALERT" in mod


def test_rule_logic_comes_from_the_rule():
    lines = cs.rule_logic_text(RULES["cs-lin-012"])
    assert any("3 times within 300 s for the same user" in l for l in lines)
    assert any("'pam_unix(sshd:'" in l for l in lines)
