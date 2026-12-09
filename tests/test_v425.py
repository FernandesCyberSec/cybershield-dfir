"""v4.25: process lineage, replay of recorded logs, case studies, user systemd units."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

CASES = cs.load_cases()["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_case_replays_to_its_expected_detections(case):
    got = cs.replay(case["logs"])
    assert [d["id"] for d in got] == case["expect"]
    assert all(d["time"] for d in got)                                        # event times, not replay time
    assert "questions" not in case and len(case["analysis"]) >= 3
    for step in case["analysis"]:
        assert step["explanation"] and all(1 <= k <= len(case["logs"]) for k in step["evidence"])
    assert case["solution"]["timeline"] and case["solution"]["response"]


def test_replay_uses_event_time_for_correlation():
    """Six guesses spread over 10 minutes are not 5 within 60 s, even when replayed in a millisecond."""
    lines = [{"source": "/var/log/auth.log", "line": f"2026-11-28T03:{10 + 2 * i:02d}:00.000000+00:00 oem sshd[1]: "
              "Failed password for deploy from 203.0.113.77 port 1 ssh2"} for i in range(6)]
    assert [d["id"] for d in cs.replay(lines)] == []


def test_process_lineage_from_audit_records_and_proc(tmp_path):
    night = cs.replay(next(c for c in CASES if c["id"] == "night-ssh")["logs"])
    assert night[-1]["lineage"].endswith("sudo rm -f /var/log/auth.log.1(9150) > rm(9152)")
    lin = cs.ProcessLineage(proc=str(tmp_path))
    for pid, ppid, comm, cmd in ((1, 0, "systemd", "/sbin/init"), (800, 1, "sshd", "sshd: mint"), (900, 800, "bash", "-bash")):
        (tmp_path / str(pid)).mkdir()
        (tmp_path / str(pid) / "stat").write_text(f"{pid} ({comm}) S {ppid} 1 1 0")
        (tmp_path / str(pid) / "cmdline").write_bytes(cmd.encode().replace(b" ", b"\0") + b"\0")
    assert lin.chain(900) == "/sbin/init(1) > sshd: mint(800) > -bash(900)"
    assert lin.chain(4242) == ""
    alert = {"details": 'type=SYSCALL ... ppid=900 pid=950 auid=1000 comm="cat" exe="/usr/bin/cat" key="cs_honeytoken"'}
    assert cs.alert_lineage(lin, alert) == "/sbin/init(1) > sshd: mint(800) > -bash(900) > cat(950)"
    assert cs.alert_pid({"details": 'CONNECTION - [PID="7200" UID="1000"]'}) == 7200


def test_line_epoch_formats():
    assert cs.line_epoch("type=SYSCALL msg=audit(1796815200.123:5): x") == 1796815200
    assert cs.line_epoch("2026-12-09T11:20:00.000Z oem x") == cs.line_epoch("2026-12-09T11:20:00+00:00 oem x") == 1796815200
    assert cs.line_epoch("12/09/2026-11:20:00.441190  [**] x") == 1796815200
    assert cs.line_epoch("Dec  9 11:20:00 oem x") is None


def test_case_explains_each_step_from_its_evidence(tmp_path):
    case = CASES[0]
    out = []
    prog = str(tmp_path / "p.json")
    assert cs.replay_case(case["id"], out=out.append, progress_file=prog) == 0
    text = "\n".join(out)
    assert "nothing is written to the vault" in text and "process tree:" in text and "ANALYSIS, STEP BY STEP" in text
    assert "[line 7, auth.log] " + case["logs"][6]["line"] in text                 # the real recorded line, whole
    assert "(proctitle decoded: ss -tlnp)" in text and "SUMMARY" in text and "203.0.113.77" in text
    assert "Your answer" not in text and "Score" not in text
    assert cs.load_progress(prog)["lessons"]["case:" + case["id"]]["read"]
    assert cs.replay_case("nope", out=out.append) == 2 and "No case" in cs.solution_text("nope")
    assert "[studied]" in cs.cases_text(prog=cs.load_progress(prog))


def test_content_validation_replays_the_cases(tmp_path):
    import shutil
    d = tmp_path / "c"
    d.mkdir()
    pairs = {"rules/sigma_rules.json": "sigma_rules.json", "rules/references.json": "references.json",
             "rules/learn/linux.json": "learn.json", "rules/learn/glossary.json": "glossary.json",
             "rules/learn/playbooks.json": "playbooks.json", "rules/learn/academy.json": "academy.json",
             "rules/learn/cases.json": "cases.json", "rules/learn/controls.json": "controls.json"}
    root = os.path.join(os.path.dirname(__file__), "..")
    for src, name in pairs.items():
        shutil.copy(os.path.join(root, src), d / name)
    assert cs.validate_content(str(d)) == []
    data = json.load(open(d / "cases.json"))
    data["cases"][0]["expect"] = ["cs-lin-003"]
    json.dump(data, open(d / "cases.json", "w"))
    assert any("case night-ssh: replay gives" in p for p in cs.validate_content(str(d)))
    data["cases"][0]["expect"] = cs.load_cases()["cases"][0]["expect"]
    data["cases"][0]["analysis"][0]["evidence"] = [999]
    json.dump(data, open(d / "cases.json", "w"))
    assert any("cites a line that does not exist" in p for p in cs.validate_content(str(d)))


def test_user_systemd_units_are_watched():
    paths = dict(cs.FIM_CATEGORIES)["systemd"] if hasattr(cs, "FIM_CATEGORIES") else None
    src = open(os.path.join(os.path.dirname(__file__), "..", "linux", "cybershield_linux.py")).read()
    assert '"/home/*/.config/systemd/user/*.service"' in src and (paths is None or "/home/*/.config/systemd/user/*.service" in paths)
