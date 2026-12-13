"""v4.30: control self-assessment (risk): evidence-based checks on the machine, declared answers, posture, priorities,
content validation, and Academy M10."""
import json
import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

NOW = 1_796_830_000.0          # 2026-12-09
DATA = cs.load_controls()
CTL = {c["id"]: c for c in DATA["controls"]}


def probe(tmp_path, files=None, cmds=None, euid=1000, user="mint"):
    for path, text in (files or {}).items():
        p = tmp_path / path.lstrip("/")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    cmds = cmds or {}

    def runner(cmd):
        for key, out in cmds.items():
            if " ".join(cmd).startswith(key):
                return out
        return ""
    return cs.HostProbe(str(tmp_path), runner, user=user, euid=euid, now=NOW)


def check(name, pr):
    return cs.CONTROL_CHECKS[name](pr, CTL[next(i for i, c in CTL.items() if c["check"] == name)])


APT_SEC = ("Inst libexpat1 [2.6.1-2ubuntu0.1] (2.6.1-2ubuntu0.2 Ubuntu:24.04/noble-security [amd64])\n"
           "Inst firefox [133.0] (134.0 linuxmint:22.2/wilma [amd64])\n")


def test_updates(tmp_path):
    lists = {"/var/lib/apt/lists/archive_InRelease": "x"}
    pr = probe(tmp_path, lists, {"env LC_ALL=C apt-get": APT_SEC})
    os.utime(tmp_path / "var/lib/apt/lists/archive_InRelease", (NOW - 86400, NOW - 86400))
    st, ev = check("updates", pr)
    assert st == "FAIL" and "1 security update(s) pending (libexpat1)" in ev and "2 update(s) in all" in ev
    pr = probe(tmp_path, cmds={"env LC_ALL=C apt-get": "Inst firefox [133.0] (134.0 linuxmint:22.2/wilma [amd64])\n"})
    assert check("updates", pr)[0] == "PASS"
    (tmp_path / "var/run").mkdir(parents=True)
    (tmp_path / "var/run/reboot-required").write_text("")
    st, ev = check("updates", pr)
    assert st == "PARTIAL" and "restart is pending" in ev
    os.remove(tmp_path / "var/run/reboot-required")
    os.utime(tmp_path / "var/lib/apt/lists/archive_InRelease", (NOW - 30 * 86400, NOW - 30 * 86400))
    st, ev = check("updates", pr)
    assert st == "PARTIAL" and "lists are old" in ev
    assert check("updates", probe(tmp_path))[0] == "UNKNOWN"


def test_autoupdate(tmp_path):
    assert check("autoupdate", probe(tmp_path))[0] == "FAIL"
    pr = probe(tmp_path, {"/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "1";\n',
                          "/usr/bin/unattended-upgrade": ""})
    assert check("autoupdate", pr) == ("PASS", "unattended-upgrades enabled (20auto-upgrades)")
    pr = probe(tmp_path / "m", {"/var/lib/linuxmint/mintupdate-automatic-upgrades-enabled": ""})
    assert check("autoupdate", pr)[0] == "PASS"


@pytest.mark.parametrize("name,ver,status", [("Linux Mint", "22.2", "PASS"), ("Linux Mint", "21.3", "PARTIAL"),
                                             ("Linux Mint", "20.3", "FAIL"), ("LMDE", "6", "FAIL"), ("Fedora Linux", "41", "UNKNOWN")])
def test_end_of_life(tmp_path, name, ver, status):
    pr = probe(tmp_path, {"/etc/os-release": f'NAME="{name}"\nVERSION_ID="{ver}"\n'})
    assert check("eol", pr)[0] == status


def test_encryption(tmp_path):
    pr = probe(tmp_path, cmds={"findmnt": "/dev/mapper/vgmint-root\n", "lsblk": "lvm\ncrypt\npart\ndisk\n"})
    assert check("encryption", pr)[0] == "PASS"
    pr = probe(tmp_path, cmds={"findmnt": "/dev/nvme0n1p2\n", "lsblk": "part\ndisk\n"})
    st, ev = check("encryption", pr)
    assert st == "FAIL" and "part <- disk" in ev
    assert check("encryption", probe(tmp_path))[0] == "UNKNOWN"


def test_firewall(tmp_path):
    assert check("firewall", probe(tmp_path))[0] == "FAIL"                       # ufw not installed
    base = {"/usr/sbin/ufw": "", "/etc/default/ufw": 'DEFAULT_INPUT_POLICY="DROP"\n'}
    assert check("firewall", probe(tmp_path / "a", dict(base, **{"/etc/ufw/ufw.conf": "ENABLED=no\n"})))[0] == "FAIL"
    assert check("firewall", probe(tmp_path / "b", dict(base, **{"/etc/ufw/ufw.conf": "ENABLED=yes\n"})))[0] == "PASS"
    pr = probe(tmp_path / "c", {"/usr/sbin/ufw": "", "/etc/ufw/ufw.conf": "ENABLED=yes\n", "/etc/default/ufw": 'DEFAULT_INPUT_POLICY="ACCEPT"\n'})
    assert check("firewall", pr)[0] == "PARTIAL"


def test_remote_access(tmp_path):
    ss_local = "LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 128 [::1]:631 [::]:*\n"
    assert check("remote", probe(tmp_path, cmds={"ss": ss_local}))[0] == "PASS"
    ss_ssh = ss_local + "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\nLISTEN 0 5 0.0.0.0:8080 0.0.0.0:*\n"
    st, ev = check("remote", probe(tmp_path / "a", {"/etc/ssh/sshd_config": "#PasswordAuthentication yes\n"}, {"ss": ss_ssh}))
    assert st == "FAIL" and "accepts passwords (default)" in ev and "8080" in ev
    pr = probe(tmp_path / "b", {"/etc/ssh/sshd_config": "PasswordAuthentication yes\n",
                                "/etc/ssh/sshd_config.d/10-keys.conf": "PasswordAuthentication no\n"}, {"ss": ss_ssh})
    st, ev = check("remote", pr)
    assert st == "PARTIAL" and "10-keys.conf" in ev                            # the first value read wins
    st, ev = check("remote", probe(tmp_path / "c", cmds={"ss": ss_local + "LISTEN 0 5 0.0.0.0:3389 0.0.0.0:*\n"}))
    assert st == "FAIL" and "RDP on port 3389" in ev


def test_backup(tmp_path):
    assert check("backup", probe(tmp_path))[0] == "FAIL"
    ts = {"/etc/timeshift/timeshift.json": json.dumps({"schedule_daily": "true", "schedule_weekly": "false", "exclude": []})}
    st, ev = check("backup", probe(tmp_path / "a", ts))
    assert st == "PARTIAL" and "system files only" in ev
    pr = probe(tmp_path / "b", ts, {"gsettings get org.gnome.DejaDup periodic": "true\n",
                                    "gsettings get org.gnome.DejaDup last-backup": "'2026-12-08T10:00:00Z'\n"})
    st, ev = check("backup", pr)
    assert st == "PASS" and "Déjà Dup" in ev
    home = {"/etc/timeshift/timeshift.json": json.dumps({"schedule_daily": "true", "exclude": ["+/home/mint/**"]})}
    assert check("backup", probe(tmp_path / "c", home))[0] == "PASS"


def test_screenlock(tmp_path):
    def g(lock, delay):
        return probe(tmp_path, cmds={"gsettings get org.cinnamon.desktop.screensaver lock-enabled": lock + "\n",
                                     "gsettings get org.cinnamon.desktop.session idle-delay": f"uint32 {delay}\n"})
    assert check("screenlock", g("true", 300)) == ("PASS", "the screen locks after 5 min of inactivity")
    assert check("screenlock", g("true", 1800))[0] == "PARTIAL"
    assert check("screenlock", g("true", 0))[0] == "PARTIAL"
    assert check("screenlock", g("false", 300))[0] == "FAIL"
    assert check("screenlock", probe(tmp_path, euid=0))[0] == "UNKNOWN"


def test_admin_monitoring_apparmor(tmp_path, monkeypatch):
    import grp
    monkeypatch.setattr(grp, "getgrnam", lambda g: type("G", (), {"gr_mem": ["mint"]})() if g == "sudo" else (_ for _ in ()).throw(KeyError(g)))
    assert check("admin", probe(tmp_path, user="mint"))[0] == "PARTIAL"
    assert check("admin", probe(tmp_path, user="guest"))[0] == "PASS"
    on = {"systemctl is-active cybershield": "active\n", "systemctl is-active auditd": "active\n", "timedatectl": "yes\n"}
    assert check("monitoring", probe(tmp_path, cmds=on))[0] == "PASS"
    st, ev = check("monitoring", probe(tmp_path, cmds={"systemctl is-active auditd": "active\n"}))
    assert st == "PARTIAL" and "CyberShield NO" in ev
    assert check("apparmor", probe(tmp_path / "a", {"/sys/module/apparmor/parameters/enabled": "Y\n"}))[0] == "PASS"
    assert check("apparmor", probe(tmp_path / "b", {"/sys/module/apparmor/parameters/enabled": "N\n"}))[0] == "FAIL"


def test_declared_answers_posture_and_priorities(tmp_path):
    pr = probe(tmp_path)
    prof = {"answered": "2026-12-09", "answers": {"CTL-MFA": "yes", "CTL-OFFLINE": "no", "CTL-RESTORE": "partly"}}
    results = cs.assess_controls(pr, DATA, prof)
    by = {c["id"]: (s, e) for c, s, e in results}
    assert by["CTL-MFA"][0] == "PASS" and by["CTL-OFFLINE"][0] == "FAIL" and by["CTL-RESTORE"][0] == "PARTIAL"
    assert by["CTL-IRCONTACTS"] == ("UNKNOWN", "not answered yet: cybershield --risk-profile")
    score, assessed, total = cs.posture(results)
    assert total == len(DATA["controls"]) and 0 <= score <= 100
    fake = [({"id": "A", "weight": 3}, "PASS", ""), ({"id": "B", "weight": 1}, "FAIL", ""), ({"id": "C", "weight": 2}, "PARTIAL", ""),
            ({"id": "D", "weight": 3}, "UNKNOWN", "")]
    assert cs.posture(fake) == (round(100 * (3 + 1) / 6), 3, 4)
    text = cs.controls_text(results)
    assert "PRIORITIES" in text and "not an audit, insurance or certification opinion" in text
    pos = text.index("PRIORITIES")
    assert text.index("CTL-OFFLINE", pos) < text.index("CTL-RESTORE", pos)        # weight 3 FAIL before weight 2 PARTIAL
    assert "Insurers commonly ask for: encrypted, tested backups" in text and "CIS Controls v8.1 11.4 (IG1)" in text
    assert "No control" in cs.controls_text(results, only="CTL-NOPE")


def test_profile_saved_privately_and_interactive(tmp_path):
    path = str(tmp_path / "cfg" / "risk-profile.json")
    answers = iter(["", "s", "partly", "", "no", "", "", "", ""])   # the first question is CTL-BACKUP-MANUAL; blank skips
    out = []
    cs.risk_profile_interactive(DATA, ask=lambda prompt: next(answers), out=out.append, path=path)
    saved = cs.load_risk_profile(path)
    declared = [c["id"] for c in DATA["controls"] if c["check"] == "declared"]
    assert [k for k, _, _ in cs.profile_questions(DATA)] == ["CTL-BACKUP-MANUAL"] + declared
    assert saved["answers"] == {declared[0]: "yes", declared[1]: "partly", declared[3]: "no"}
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600 and "never sent anywhere" in out[0]


def test_shipped_controls_are_valid_and_complete():
    refs = cs.load_references()
    assert cs.control_problems(DATA, refs) == []
    assert len(DATA["controls"]) >= 16 and {c["check"] for c in DATA["controls"]} == set(cs.CONTROL_CHECKS) | {"declared"}
    for c in DATA["controls"]:
        assert any(r.startswith("CSF-") for r in c["refs"]), c["id"]
        if c.get("domain") == "property":          # CIS Controls leave physical security out: ISO 27001 Annex A or ISO 31000
            assert any(r.startswith(("ISO27001-A.7", "ISO27001-A.5", "ISO31000-")) for r in c["refs"]), c["id"]
        else:
            assert any(r.startswith("CIS-") for r in c["refs"]), c["id"]


def test_invalid_controls_are_refused():
    refs = cs.load_references()
    bad = {"controls": [dict(CTL["CTL-UPDATES"], check="nonexistent"), dict(CTL["CTL-MFA"], answers={"yes": "PASS"}),
                        dict(CTL["CTL-FIREWALL"], refs=["CIS-99.9"]),
                        dict(CTL["CTL-BACKUP"], fix=[{"title": "x", "cmd": "sudo cat /etc/<FILE>"}])]}
    problems = "\n".join(cs.control_problems(bad, refs))
    assert "unknown check" in problems and "declared control needs" in problems and "CIS-99.9" in problems and "placeholder" in problems


def test_academy_m10_and_glossary():
    m10 = next(m for m in cs.load_academy()["modules"] if m["id"] == "M10")
    text = " ".join(m10["concept"])
    for needle in ("ISO 31000", "ISO/IEC 27005", "SP 800-30", "cybershield --controls", "cybershield --risk-profile", "FAIR", "cyber insurers commonly ask"):
        assert needle in text
    terms = {t["term"] for t in cs.load_glossary()}
    assert set(m10["terms"]) <= terms
    assert "M10" in cs.academy_text("M10")
