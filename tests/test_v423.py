"""v4.23: process accounting rotation, local password failure playbook, APT audit watches."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402
from tests.test_v416 import _event, _run  # noqa: E402

HEX = "726D002D66"


def test_process_accounting_archive_rotation_is_not_alerted():
    """Seen on 2026-12-09: cs-lin-019 for /var/log/account/pacct.29.gz deleted by the daily job (no session)."""
    rules = cs.load_sigma_rules("linux")
    rot = _event(600, 263, "rm", "/usr/bin/rm", "/", [('"/var/log/account/pacct.29.gz"', "DELETE")], HEX, parent="/var/log/account/")
    assert _run(rot, rules) == []
    live = _event(601, 263, "rm", "/usr/bin/rm", "/", [('"/var/log/account/pacct"', "DELETE")], HEX, parent="/var/log/account/")
    assert [a["id"] for a in _run(live, rules)] == ["cs-lin-019"]                  # the live accounting file still alerts


def test_local_password_failures_have_their_own_playbook():
    pid, pb = cs.playbook_for("cs-lin-011")
    assert pid == "local-auth-failure" and cs.playbook_for("cs-lin-003")[0] == "brute-force"
    alert = {"id": "cs-lin-011", "details": "sudo: pam_unix(sudo:auth): authentication failure; logname=mint uid=1000 euid=0 "
                                            "tty=/dev/pts/0 ruser=mint rhost=  user=mint"}
    text = cs.playbook_text(alert)
    assert "grep -F 'user=mint'" in text and "<IP>" not in text and "faillock --user mint" in text


def test_apt_paths_are_audited_for_investigations():
    rules = open(os.path.join(os.path.dirname(__file__), "..", "linux", "audit", "cybershield.rules")).read()
    for path in ("/etc/apt/sources.list.d", "/etc/apt/apt.conf.d", "/etc/apt/keyrings", "/etc/apt/trusted.gpg.d"):
        assert f"-w {path} -p wa -k cs_persist" in rules
    assert rules.rstrip().endswith("key cs_honeytoken.")                          # the installer appends decoys after it
