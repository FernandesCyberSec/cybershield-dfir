"""v5.6.15: a systemd unit or drop-in created during the minutes after an install alerts unless a package ships it
(seen on a real computer: lynis.timer.d/2130.conf, made by hand, was marked package-manager and raised nothing); enable
links to a packaged unit still count as the package's. cs-lin-019 ignores Mint's mintsystem.log and VirtualBox's
vbox-setup.log.N during updates."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402
from tests.test_v5613 import decide, event  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
RULES = cs.load_sigma_rules("linux", [os.path.join(ROOT, "rules/sigma_rules.json")])
FIM = "/var/log/cybershield/fim.log"


def snap(path, sha="aa" * 32):
    return {path: {"category": "systemd", "sha256": sha, "size": 67, "owner": 0, "mode": 0o644}}


def test_a_hand_made_drop_in_during_an_install_alerts():
    path = "/etc/systemd/system/lynis.timer.d/2130.conf"
    lines = cs.fim_diff({}, snap(path), package_context=True, owned=lambda p: False)
    assert len(lines) == 1 and "context=package-script" in lines[0]
    hits = cs.evaluate_sigma_alerts(lines[0], RULES, FIM)
    assert [h["id"] for h in hits] == ["cs-lin-015"]


def test_a_packaged_unit_during_an_install_does_not():
    path = "/etc/systemd/system/vboxdrv.service"
    lines = cs.fim_diff({}, snap(path), package_context=True, owned=lambda p: True)
    assert "context=package-manager" in lines[0]
    assert [h["id"] for h in cs.evaluate_sigma_alerts(lines[0], RULES, FIM)] == []


def test_outside_an_install_every_unit_change_alerts():
    lines = cs.fim_diff({}, snap("/etc/systemd/system/x.timer"), package_context=False, owned=lambda p: True)
    assert "context=interactive" in lines[0]
    assert [h["id"] for h in cs.evaluate_sigma_alerts(lines[0], RULES, FIM)] == ["cs-lin-015"]


def test_an_enable_link_to_a_packaged_unit_counts_as_the_packages(tmp_path, monkeypatch):
    link = tmp_path / "multi-user.target.wants" / "vboxdrv.service"
    link.parent.mkdir()
    os.symlink("/usr/lib/systemd/system/vboxdrv.service", link)
    bad = tmp_path / "multi-user.target.wants" / "evil.service"
    os.symlink("/opt/evil/evil.service", bad)
    asked = []

    def run(cmd, **k):
        asked.append(cmd[-1])
        ok = cmd[-1] == "/usr/lib/systemd/system/vboxdrv.service"
        return subprocess.CompletedProcess(cmd, 0 if ok else 1, "virtualbox-7.2: x\n" if ok else "", "")
    monkeypatch.setattr(cs.shutil, "which", lambda n: "/usr/bin/dpkg-query")
    monkeypatch.setattr(cs.subprocess, "run", run)
    assert cs.dpkg_owns(str(link)) is True
    assert cs.dpkg_owns(str(bad)) is False                  # points outside systemd's packaged folders
    assert "/opt/evil/evil.service" not in asked
    plain = tmp_path / "x.conf"
    plain.write_text("x")
    assert cs.dpkg_owns(str(plain)) is False


def test_mint_and_virtualbox_setup_logs_during_an_update_are_not_wiping():
    assert decide(event(20, "mint-adjust.py", "/usr/bin/python3.12", ["/var/log/mintsystem.log"], syscall=257,
                        ses="2", tty="pts0")) == []
    assert decide(event(21, "mv", "/usr/bin/mv", ["/var/log/vbox-setup.log.3", "/var/log/vbox-setup.log.4"], syscall=82,
                        ses="2", tty="pts0")) == []
    out = decide(event(22, "mv", "/usr/bin/mv", ["/var/log/vbox-setup.log.3", "/var/log/auth.log"], syscall=82,
                       ses="2", tty="pts0"))
    assert [a["id"] for a in out] == ["cs-lin-019"]


def test_cybershields_own_units_during_its_install_count_as_its_own(tmp_path, monkeypatch):
    monkeypatch.setattr(cs.shutil, "which", lambda n: "/usr/bin/dpkg-query")
    monkeypatch.setattr(cs.subprocess, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 1, "", ""))
    assert cs.dpkg_owns("/etc/systemd/system/cybershield-dfir.service") is True
    assert cs.dpkg_owns("/etc/systemd/system/cybershield-evil.service") is False
    link = tmp_path / "cybershield-doctor.timer"
    os.symlink("/etc/systemd/system/cybershield-doctor.timer", link)
    assert cs.dpkg_owns(str(link)) is True
    # outside an install window any change to them alerts (context=interactive)
    lines = cs.fim_diff({}, snap("/etc/systemd/system/cybershield-dfir.service"), package_context=False)
    assert [h["id"] for h in cs.evaluate_sigma_alerts(lines[0], RULES, FIM)] == ["cs-lin-015"]
