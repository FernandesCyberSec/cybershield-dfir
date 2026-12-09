"""v4.28: commands that run as shown (no placeholders) and field explanations for the alert's own values."""
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
SU = ("Dec  9 11:19:45 oem su: pam_unix(su-l:auth): authentication failure; logname=mint uid=1000 euid=0 tty=/dev/pts/1 "
      "ruser=mint rhost=  user=root")
LOCK = ("Dec  9 12:00:01 oem cinnamon-screensaver-pam-helper: pam_unix(cinnamon-screensaver:auth): authentication failure; "
        "logname=mint uid=1000 euid=1000 tty=:0 ruser= rhost=  user=mint")


def all_steps():
    books, cards = cs.load_playbooks(), cs.load_learn()
    out = [("preserve", books["preserve"])]
    out += [(pid, s) for pid, b in books["playbooks"].items() for s in b["steps"]]
    out += [(rid, s) for rid, c in cards.items() for s in c.get("steps", [])]
    return out


def test_shipped_steps_have_no_placeholders_and_a_command_for_every_missing_value():
    for where, step in all_steps():
        assert cs.step_problems(step) == [], (where, step["title"])
        for vals in ({"rule": "cs-lin-001"},):
            cmd, _ = cs.fill_step(step, vals)
            assert not cs.PLACEHOLDER_RE.search(cmd) and "{" + "path}" not in cmd, (where, cmd)


def test_values_taken_from_the_alert():
    v = cs.alert_values({"details": SU})
    assert v["user"] == "root" and v["tty"] == "pts/1"
    v = cs.alert_values({"details": 'type=SYSCALL syscall=257 tty=pts0 ses=3 exe="/usr/bin/tee" key="cs_persist" name="/etc/cron.d/x"'})
    assert v["tty"] == "pts/0" and v["session"] == "3" and v["program"] == "/usr/bin/tee" and v["path"] == "/etc/cron.d/x"
    assert "session" not in cs.alert_values({"details": "ses=4294967295"})
    v = cs.alert_values({"details": "12/09/2026-16:10:02.441190  [**] [1:2024897:3] ET EXPLOIT x [**] {TCP} 1.2.3.4:1 -> 10.0.0.2:8080"})
    assert v["sid"] == "2024897"
    v = cs.alert_values({"details": "type=SECCOMP msg=audit(1:2): auid=1000 sig=31 arch=c000003e syscall=59 compat=0 code=0x0"})
    assert v["syscall"] == "59"
    v = cs.alert_values({"details": 'opensnitch CONNECTION - [ DSTHOST="x.example" PATH="/tmp/.x/updater" UID="1000" ]'})
    assert v["program"] == "/tmp/.x/updater"


def test_step_with_and_without_the_value():
    step = cs.playbook_for("cs-lin-011")[1]["steps"][4]
    assert "terminate-session" in step["cmd"]
    cmd, note = cs.fill_step(step, cs.alert_values({"details": SU}))
    assert "awk -v t=pts/1" in cmd and "read -rp" in cmd and note == ""      # asks before ending the session
    cmd, note = cs.fill_step(step, {"rule": "cs-lin-011"})
    assert cmd == "loginctl list-sessions --no-pager" and "terminal" in note
    cmd, note = cs.fill_step(step, {}, from_alert=False)
    assert note.startswith("Without an alert")


def test_rule_only_views_show_runnable_commands():
    for rid in cs.load_learn():
        text = "\n".join(line.split("$ ", 1)[1] for line in (cs.explain_rule(rid) + "\n" + cs.playbook_text(rid)).splitlines()
                         if line.lstrip().startswith("$ "))
        assert text and not cs.PLACEHOLDER_RE.search(text), rid
        assert not any("{" + v + "}" in text for v in cs.PLAYBOOK_VARS if v != "rule"), rid
        assert "<PATH>" not in text and "<IP>" not in text and "<USER>" not in text


def test_field_explanations_follow_the_real_values():
    lesson = cs.load_academy()["lessons"]["cs-lin-011"]
    rows = {k: m for k, _, m in cs.evidence_explained(lesson, SU)}
    assert "service su-l" in rows["pam_unix(sudo:auth)"] and "full login shell" in rows["pam_unix(sudo:auth)"]
    assert "sudo" not in rows["uid=1000 euid=0"] and "running with the rights of root" in rows["uid=1000 euid=0"]
    rows = {k: m for k, _, m in cs.evidence_explained(lesson, LOCK)}
    assert "screen lock" in rows["pam_unix(sudo:auth)"] and "rights of user id 1000" in rows["uid=1000 euid=0"]
    assert "root" not in rows["uid=1000 euid=0"]
    # an explanation that lists the possible values is not rewritten
    lesson = cs.load_academy()["lessons"]["cs-lin-037"]
    line = ("2026-12-09T11:00:00Z oem cybershield-behaviour: EXEC_FROM_DOWNLOAD path=/tmp/run.sh where=temporary age=5s "
            'exe="/usr/bin/bash" cmd="bash /tmp/run.sh" pid=1 ppid=2 uid=1000 user=mint')
    rows = {k: m for k, _, m in cs.evidence_explained(lesson, line)}
    assert rows["where=downloads"] == "downloads (recent) or temporary"


def test_lesson_samples_explain_themselves_unchanged():
    for rid, lesson in cs.load_academy()["lessons"].items():
        base = {k: m for k, _, m in cs.evidence_fields(lesson, lesson["sample"])}
        for key, _, meaning in cs.evidence_explained(lesson, lesson["sample"]):
            assert meaning.startswith(base[key]), (rid, key)


def test_content_pack_with_a_placeholder_is_refused(tmp_path):
    d = tmp_path / "c"
    shutil.copytree(os.path.join(ROOT, "rules", "learn"), d)
    for f in ("sigma_rules.json", "references.json", "content.json"):
        shutil.copy(os.path.join(ROOT, "rules", f), d / f)
    shutil.copy(d / "linux.json", d / "learn.json")
    assert cs.validate_content(str(d)) == []
    books = json.loads((d / "playbooks.json").read_text())
    books["playbooks"]["persistence-cron"]["steps"][0]["cmd"] = "sudo cat /etc/cron.d/<FILE>"
    books["playbooks"]["persistence-cron"]["steps"][1].pop("without")
    (d / "playbooks.json").write_text(json.dumps(books))
    problems = cs.validate_content(str(d))
    assert any("placeholder" in p for p in problems) and any("no 'without' command" in p for p in problems)
