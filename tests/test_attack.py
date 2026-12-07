"""ATT&CK coverage: the Navigator layer and the SVG are generated from the rules and their validation evidence."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tools import attack_layer as al  # noqa: E402
from linux import cybershield_linux as cs  # noqa: E402

LAYER = json.load(open(al.LAYER, encoding="utf-8"))


def test_generated_files_are_up_to_date():
    assert al.main(["--check"]) == 0


def test_every_rule_technique_and_tactic_is_in_the_layer():
    scored = {(t["techniqueID"], t["tactic"]) for t in LAYER["techniques"] if "score" in t}
    for r in al.load_rules():
        if r["mitre"] == "-":
            continue                                   # context rule, deliberately mapped to no technique
        tech = r["mitre"].split()[0]
        for tag in r["tags"]:
            tac = tag.split(".", 1)[1]
            if tac in al.TACTIC_NAMES:
                assert (tech, tac) in scored, (r["id"], tech, tac)


def test_layer_entries_are_unique_and_parents_expanded():
    keys = [(t["techniqueID"], t["tactic"]) for t in LAYER["techniques"]]
    assert len(keys) == len(set(keys))
    for t in LAYER["techniques"]:
        if "." in t["techniqueID"]:
            parent = t["techniqueID"].split(".")[0]
            assert any(p["techniqueID"] == parent and p["tactic"] == t["tactic"] and p["showSubtechniques"]
                       for p in LAYER["techniques"])


def test_colour_follows_validation_evidence():
    cells = al.coverage()
    assert cells[("T1548.003", "privilege-escalation")]["level"] == "emulated"     # Atomic tests detected
    assert cells[("T1685.005", "defense-impairment")]["level"] == "samples"         # Windows not emulated yet
    t1136 = cells[("T1136.001", "persistence")]
    assert t1136["platforms"] == {"Linux": "emulated", "Windows": "samples"}      # green cell does not hide Windows


def test_a_new_rule_without_evidence_is_grey():
    rule = {"id": "cs-lin-999", "platform": "linux", "mitre": "T1059.004 Command and Scripting Interpreter: Unix Shell",
            "tags": ["attack.execution", "attack.t1059.004"]}
    cells = al.coverage(al.load_rules() + [rule])
    assert cells[("T1059.004", "execution")]["level"] == "untested"
    layer = al.build_layer(cells)
    entry = next(t for t in layer["techniques"] if t["techniqueID"] == "T1059.004")
    assert entry["color"] == al.LEVELS["untested"][1]


def test_rule_without_tactic_tag_is_refused():
    bad = {"id": "cs-lin-998", "platform": "linux", "mitre": "T1059 Command and Scripting Interpreter", "tags": ["attack.t1059"]}
    try:
        al.coverage([bad])
    except SystemExit as e:
        assert "tactic" in str(e)
    else:
        raise AssertionError("a rule without an ATT&CK tactic tag must be refused")


def test_svg_shows_every_tactic_and_gaps():
    svg = open(al.SVG, encoding="utf-8").read()
    assert svg.count("no detection") == sum(1 for t, _ in al.TACTICS if not any(c["tactic"] == t for c in al.coverage().values()))
    for _, name in al.TACTICS:
        assert name.split()[0] in svg


def test_cli_coverage_reads_validation_from_the_layer():
    out = cs.coverage_report(layer_paths=[al.LAYER])
    assert "T1110.001" in out and "cs-lin-003, cs-lin-011, cs-lin-012, cs-win-4625" in out and "Linux: emulated, Windows: samples" in out
    out = cs.coverage_report(layer_paths=["/nonexistent.json"])
    assert "unknown (layer not installed)" in out
