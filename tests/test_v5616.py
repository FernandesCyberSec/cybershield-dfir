"""v5.6.16: the daily check no longer reports the detection service down while an install or a package upgrade is
restarting it (seen on a real computer: cs-lin-040 at 10:48:26, less than a second after the service started)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def test_waits_while_the_service_is_starting():
    states = iter(["activating", "activating", "active"])
    slept = []
    assert cs.wait_for_service(lambda cmd: next(states) + "\n", sleep=slept.append) == "active"
    assert len(slept) == 2


def test_a_service_that_stays_down_is_still_reported_after_the_limit():
    slept = []
    assert cs.wait_for_service(lambda cmd: "inactive\n", sleep=slept.append, limit=15) == "inactive"
    assert len(slept) == 15


def test_an_active_service_is_not_waited_for():
    slept = []
    assert cs.wait_for_service(lambda cmd: "active\n", sleep=slept.append) == "active" and slept == []


def test_the_installer_enables_the_daily_timer_only_once_the_service_is_up():
    src = open(os.path.join(ROOT, "linux/install-linux.sh")).read()
    restart = src.index("systemctl restart cybershield-dfir.service")
    enable = src.index("systemctl enable --now cybershield-doctor.timer")
    running = src.index('echo "[OK] Service running."')
    assert restart < enable < running
    assert src.count("enable --now cybershield-doctor.timer") == 1
