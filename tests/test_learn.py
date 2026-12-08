"""Teaching cards (v4.15): every Linux rule has one, in international English (v4.17), with runnable steps and a lab
that matches its rule."""
import json
import re
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

HERE = os.path.dirname(__file__)
LEARN = json.load(open(os.path.join(HERE, "..", "rules", "learn", "linux.json"), encoding="utf-8"))
RULES = json.load(open(os.path.join(HERE, "..", "rules", "sigma_rules.json"), encoding="utf-8"))


def test_every_linux_rule_has_a_card_in_english():
    linux = {r["id"] for r in RULES if r["platform"] == "linux"}
    assert linux == set(LEARN)
    for rid, card in LEARN.items():
        for field in ("what", "why", "attacker"):
            assert isinstance(card[field], str) and card[field].strip(), (rid, field)
            assert not re.search("[ãõçáéíóúâêô]", card[field]), (rid, field)
        assert card["steps"], rid
        for step in card["steps"]:
            assert isinstance(step["title"], str) and step["title"] and step["cmd"].strip(), rid


def test_labs_expect_a_real_rule_and_never_touch_real_data():
    ids = {r["id"] for r in RULES}
    for rid, card in LEARN.items():
        lab = card.get("lab")
        if not lab:
            continue
        assert lab["expect"] in ids, rid
        text = lab["cmd"] + " " + lab.get("cleanup", "")
        assert "rm -rf" not in text and not re.search(r"chattr -i /(boot|home|root|usr|var|etc)\b", text), rid
        assert not any(w in text for w in ("mkfs", "dd if=", "> /etc/passwd")), rid


def test_placeholders_are_marked():
    for rid, card in LEARN.items():
        for step in card["steps"]:
            for word in ("SESSAO", "FICHEIRO", "CAMINHO", "PROGRAMA", "NUMERO"):
                assert word not in step["cmd"], (rid, step["cmd"])


def test_explain_in_english_whatever_is_asked():
    en = cs.explain_rule("cs-lin-024")
    assert cs.explain_rule("cs-lin-024", "PT") == en                  # an old 'PT' setting changes nothing
    assert "WHAT IT IS" in en and "STEP 1" in en and "cat ~/.aws/credentials" in en
    assert "MIT License" in en and "T1552.001" in en
    assert "No learning card" in cs.explain_rule("cs-win-1102", "EN")
