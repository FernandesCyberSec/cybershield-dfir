"""Tests for the adversary-emulation harness (nothing here runs an attack)."""
import json
import os
import re
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "emulation"))
import run_emulation as em  # noqa: E402

PLAN = json.load(open(os.path.join(ROOT, "emulation", "plan.json"), encoding="utf-8"))
RULE_IDS = {r["id"] for r in json.load(open(os.path.join(ROOT, "rules", "sigma_rules.json"), encoding="utf-8"))}


def test_plan_is_consistent_with_the_rules():
    ids = [t["id"] for t in PLAN["tests"]]
    assert len(ids) == len(set(ids))
    for t in PLAN["tests"]:
        assert t["platform"] in ("linux", "windows") and re.fullmatch(r"T\d{4}(\.\d{3})?", t["technique"])
        assert set(t["expect"]) <= RULE_IDS, f"{t['id']} expects unknown rules"
        assert ("atomic" in t) != ("custom" in t)
        if "atomic" in t:
            assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", t["atomic"]["guid"])
        if not t["expect"]:
            assert "gap" in t.get("note", "").lower(), "an empty expectation must be documented as a known gap"


def test_plan_never_downloads_code():
    text = json.dumps(PLAN).lower()
    for bad in ("| bash", "|bash", "iex(", "downloadstring", "invoke-expression", "| sh"):
        assert bad not in text


@pytest.mark.parametrize("expected, fired, outcome, extra", [
    (["cs-lin-005"], ["cs-lin-005", "cs-lin-002"], "DETECTED", ["cs-lin-002"]),
    (["cs-win-4720", "cs-win-4732"], ["cs-win-4720"], "PARTIAL", []),
    (["cs-lin-007"], ["cs-lin-001"], "MISSED", ["cs-lin-001"]),
    ([], [], "GAP-CONFIRMED", []),
    ([], ["cs-win-1102"], "UNEXPECTED-DETECTION", ["cs-win-1102"]),
])
def test_classify(expected, fired, outcome, extra):
    assert em.classify(expected, fired) == (outcome, extra)


def test_read_new_rule_ids_only_after_offset(tmp_path):
    siem = tmp_path / "siem.jsonl"
    siem.write_text(json.dumps({"rule_id": "old"}) + "\n")
    offset = em.siem_size(str(siem))
    with open(siem, "a") as f:
        f.write(json.dumps({"rule_id": "cs-lin-005"}) + "\n" + "not json\n" + json.dumps({"rule_id": None}) + "\n")
    assert em.read_new_rule_ids(str(siem), offset) == ["cs-lin-005"]


def test_atomic_command_quotes_input_arguments():
    t = {"technique": "T1685.005", "atomic": {"guid": "e6abb60e-26b8-41da-8aae-0c35174b0967", "input_args": {"log_name": "Sec'urity"}}}
    cmd = em.atomic_command(t, "/m/Invoke-AtomicRedTeam.psd1", "/a/atomics", "cleanup")
    assert "-TestGuids e6abb60e-26b8-41da-8aae-0c35174b0967" in cmd and "log_name = 'Sec''urity'" in cmd and cmd.endswith(" -Cleanup")


def test_refuses_to_run_without_the_vm_acknowledgement(capsys):
    assert em.main(["--only", "lin-T1136.001-1"]) == 2
    assert "disposable VM" in capsys.readouterr().err


def test_dry_run_and_list_do_not_execute(monkeypatch, capsys):
    monkeypatch.setattr(em, "run", lambda *a, **k: pytest.fail("must not execute anything"))
    assert em.main(["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "Invoke-AtomicTest T1136.001 -TestGuids 40d8eabd" in out and "DRY-RUN" in out
    assert em.main(["--list"]) == 0


def test_restore_files_puts_back_content_and_mode(tmp_path, monkeypatch):
    f = tmp_path / "sudoers"
    f.write_text("original\n")
    os.chmod(f, 0o440)
    saved = em.backup_files([str(f)])
    os.chmod(f, 0o644)
    f.write_text("Defaults !tty_tickets\n")
    em.restore_files(saved)
    assert f.read_text() == "original\n" and (os.stat(f).st_mode & 0o777) == 0o440
