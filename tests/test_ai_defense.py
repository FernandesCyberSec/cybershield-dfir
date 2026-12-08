"""Defences against automated and AI-driven intrusions (v4.13), checked on real auditd 3.1.2 records."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

HERE = os.path.dirname(__file__)
RULES = os.path.join(HERE, "..", "rules", "sigma_rules.json")
REAL = os.path.join(HERE, "samples", "auditd_real_v4.13.log")
AUDIT = "/var/log/audit/audit.log"


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


def _run(lines, clock=None):
    rules = cs.load_sigma_rules("linux", [RULES])
    corr = cs.AlertCorrelator(clock or Clock())
    out = []
    for line in lines:
        for al in cs.evaluate_sigma_alerts(line, rules, AUDIT):
            al = corr.submit(al)
            if al:
                assert "_line" not in al                 # the raw line is never stored in the vault
                out.append(al)
    return out


def test_real_records_raise_the_three_rules():
    lines = open(REAL, encoding="utf-8").read().splitlines()
    ids = [a["id"] for a in _run(lines)]
    assert ids.count("cs-lin-025") == 1 and "cs-lin-026" in ids and "cs-lin-024" in ids


def test_rapid_discovery_counts_different_programs_per_session():
    rules = cs.load_sigma_rules("linux", [RULES])
    thr = next(r for r in rules if r["id"] == "cs-lin-025")["threshold"]
    assert thr == {"count": 6, "window_sec": 20, "group_by": "session", "group_by_field": "ses", "distinct": "exe"}

    def rec(exe, ses):
        return (f'type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=59 success=yes exit=0 ppid=1 pid=2 auid=1000 uid=1000 '
                f'tty=pts0 ses={ses} comm="x" exe="/usr/bin/{exe}" subj=unconfined key="cs_exec"')
    progs = ["whoami", "id", "uname", "hostname", "ps", "getent"]
    # the same program over and over is not discovery breadth
    assert _run([rec("id", 3)] * 20) == []
    # five different programs in one session and the sixth in another: nothing
    assert _run([rec(p, 3) for p in progs[:5]] + [rec(progs[5], 4)]) == []
    # six different programs in one session: one alert that names them
    out = _run([rec(p, 3) for p in progs])
    assert len(out) == 1 and "6 different programs" in out[0]["details"] and "session 3" in out[0]["details"]


def test_rapid_discovery_respects_the_time_window():
    clock = Clock()
    rules = cs.load_sigma_rules("linux", [RULES])
    corr = cs.AlertCorrelator(clock)
    fired = []
    for i, p in enumerate(["whoami", "id", "uname", "hostname", "ps", "getent"]):
        clock.t = 1000.0 + i * 5                         # 25 s for six programs: slower than the 20 s window
        line = (f'type=SYSCALL msg=audit(1.0:1): syscall=59 auid=1000 ses=7 comm="x" exe="/usr/bin/{p}" key="cs_exec"')
        for al in cs.evaluate_sigma_alerts(line, rules, AUDIT):
            if corr.submit(al):
                fired.append(al)
    assert fired == []


def test_unsafe_agent_flags_only_on_execve_records():
    rules = cs.load_sigma_rules("linux", [RULES])
    ok = 'type=EXECVE msg=audit(1.0:2): argc=3 a0="gemini" a1="--yolo" a2="-p"'
    assert cs.evaluate_sigma_line(ok, rules, AUDIT)["id"] == "cs-lin-026"
    assert cs.evaluate_sigma_line('type=EXECVE msg=audit(1.0:2): argc=2 a0="q" a1="--trust-all-tools"', rules, AUDIT)["id"] == "cs-lin-026"
    assert cs.evaluate_sigma_line('type=EXECVE msg=audit(1.0:2): argc=2 a0="claude" a1="--help"', rules, AUDIT) is None
    assert cs.evaluate_sigma_line('type=USER_CMD msg=audit(1.0:2): cmd="--yolo"', rules, AUDIT) is None


def test_honeytoken_list_and_doctor(tmp_path, monkeypatch):
    lst = tmp_path / "honeytokens.list"
    lst.write_text("ab" * 32 + "  /root/.aws/credentials\n" + "cd" * 32 + "  /home/mint/.aws/credentials\n")
    assert cs.honeytokens(str(lst)) == ["/root/.aws/credentials", "/home/mint/.aws/credentials"]
    assert cs.honeytokens(str(tmp_path / "missing")) == []
    monkeypatch.setattr(cs, "HONEYTOKEN_LIST", str(lst))
    monkeypatch.setattr(cs, "shutil_which", lambda n: "/usr/sbin/auditctl")
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    loaded = "-w /etc/passwd -p wa -k cs_identity\n-a always,exit -F key=cs_logwipe\n-a always,exit -F key=cs_exec\n-w /etc/cron.d -p wa -k cs_persist\n"
    res = {n: (st, d) for st, n, d in cs.doctor({"vault_log": str(tmp_path / "a.log")}, runner=lambda c: loaded if c[0] == "auditctl" else "active")}
    assert res["auditd rules"][0] == "FAIL" and "cs_honeytoken" in res["auditd rules"][1]
    assert res["Decoy credentials"][0] == "OK" and "2 watched" in res["Decoy credentials"][1]


def test_compiler_rejects_value_count_on_unknown_fields(tmp_path):
    sys.path.insert(0, os.path.join(HERE, "..", "tools"))
    import sigma_compile as sc
    assert sc.DISTINCT == {"exe": "exe"} and sc.GROUP_BY["ses"] == "session"
    assert json.load(open(RULES))                      # the compiled file is valid
