"""v5.3: prove it (lab exercises in a row, proofs from the vault), this computer's ATT&CK map, open-only queue."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

NOW = 1797000000          # 2026-12-13


def _siem(tmp_path, titles):
    p = tmp_path / "siem.jsonl"
    with open(p, "w") as f:
        for ts, title in titles:
            f.write(json.dumps({"timestamp": ts, "rule_id": None, "severity": "LAB", "title": title}) + "\n")
        f.write(json.dumps({"timestamp": "2026-12-12T10:00:00Z", "rule_id": "cs-lin-001", "severity": "MEDIUM",
                            "title": "Privileged Sudo Command Execution"}) + "\n")
    return str(p)


def test_proofs_come_from_the_vaults_lab_records(tmp_path):
    path = _siem(tmp_path, [
        ("2026-12-12T10:01:00Z", "Lab exercise LAB-20261212-100000 (started 2026-12-12T10:00:00Z) cs-lin-014 "
                                 "result=detected after 41 s cleanup=OK by mint"),
        ("2026-12-12T10:05:00Z", "Lab exercise LAB-20261212-100400 (started 2026-12-12T10:04:00Z) cs-lin-019 "
                                 "result=not detected cleanup=none by mint"),
        ("2026-12-12T11:05:00Z", "Lab exercise LAB-20261212-110400 (started 2026-12-12T11:04:00Z) cs-lin-019 "
                                 "result=detected after 3 s cleanup=none by mint"),
        ("2026-12-12T11:06:00Z", "Triage close abc (cs-lin-014) by mint verdict=benign: lab exercise LAB-x"),
    ])
    p = cs.detection_proofs({}, now=NOW, path=path)
    assert set(p) == {"cs-lin-014", "cs-lin-019"}
    assert p["cs-lin-014"]["detected"] and p["cs-lin-014"]["seconds"] == 41 and p["cs-lin-014"]["age_days"] == 0
    assert p["cs-lin-019"]["lab_id"] == "LAB-20261212-110400" and p["cs-lin-019"]["detected"]     # the newest one counts
    text = cs.proofs_text({}, proofs=p)
    assert "proven 2026-12-12, 41 s" in text and "never tested" in text and "--prove-it" in text


def test_prove_it_runs_every_lab_once_confirmed(monkeypatch):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    labs = cs.lab_cards()
    assert labs["cs-lin-027"][1].get("network")              # contacts the internet: only with --network
    ran, lines = [], []
    code = cs.prove_it({}, ask=lambda _: "no", out=lines.append, run_one=ran.append)
    assert code == 2 and not ran and "Cancelled" in lines[-1]
    results = {"cs-lin-019": 1}
    code = cs.prove_it({}, ask=lambda _: "RUN", out=lines.append,
                       run_one=lambda r: ran.append(r) or results.get(r, 0))
    assert ran == [r for r in labs if r != "cs-lin-027"] and code == 1
    out = "\n".join(lines)
    assert "Left out (they contact the internet; add --network): cs-lin-027" in out
    assert f"RESULT: {len(ran) - 1} proven, 1 not detected, 0 not run." in out and "NOT DETECTED cs-lin-019" in out
    ran.clear()
    assert cs.prove_it({}, ["cs-lin-014", "cs-lin-027"], assume_yes=True, out=lines.append,
                       run_one=lambda r: ran.append(r) or 0) == 0 and ran == ["cs-lin-014", "cs-lin-027"]
    assert cs.prove_it({}, ["cs-lin-999"], assume_yes=True, out=lines.append, run_one=ran.append) == 2
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    assert cs.prove_it({}, assume_yes=True, out=lines.append, run_one=ran.append) == 2


def _runner(c):
    if c[:2] == ["auditctl", "-l"]:
        return "-w /var/log -p wa -k cs_logwipe\n-a always,exit -F arch=b64 -S execve -k cs_exec\n-k cs_honeytoken\n-k cs_identity"
    if c[:2] == ["auditctl", "-s"]:
        return "enabled 1"
    if c[1] == "is-active":
        return "active" if c[2] in ("cybershield-dfir", "cybershield-doctor.timer", "opensnitch") else "inactive"
    return ""


def test_attack_map_colours_by_what_was_shown_here(tmp_path, monkeypatch):
    real = os.path.exists                       # the same answer whether or not this computer has an auth.log
    monkeypatch.setattr(os.path, "exists", lambda p: True if p == "/var/log/auth.log" else real(p))
    proofs = {"cs-lin-014": {"lab_id": "LAB-1", "detected": True, "seconds": 41, "age_days": 2},
              "cs-lin-019": {"lab_id": "LAB-2", "detected": False, "seconds": None, "age_days": 0},
              "cs-lin-015": {"lab_id": "LAB-3", "detected": True, "seconds": 50, "age_days": 200}}
    rows, layer = cs.attack_map({}, proofs=proofs, runner=_runner, fired={"cs-lin-001": "2026-12-12T10:00:00Z"})
    st = {r["rule"]: (r["state"], r["why"]) for r in rows}
    assert st["cs-lin-014"] == ("proven", "exercise LAB-1 detected in 41 s")
    assert st["cs-lin-001"] == ("proven", "fired on a real event on 2026-12-12")
    assert st["cs-lin-019"][0] == "blind" and "not detected" in st["cs-lin-019"][1]   # tested and missed: blind
    assert st["cs-lin-004"] == ("blind", "missing here: Suricata")
    assert st["cs-lin-015"] == ("ready", "proof is 200 days old")
    assert st["cs-lin-024"][0] == "ready" and "cs_honeytoken" in st["cs-lin-024"][1]
    assert st["cs-lin-040"][0] == "ready" and "cybershield-doctor.timer" in st["cs-lin-040"][1]
    techs = {t["techniqueID"]: t for t in layer["techniques"]}
    assert techs["T1053.003"]["color"] == cs.MAP_COLOURS["proven"] and techs["T1190"]["color"] == cs.MAP_COLOURS["blind"]
    assert all(t.startswith("T") for t in techs) and layer["versions"]["attack"] == "20"
    assert [i["color"] for i in layer["legendItems"]] == [cs.MAP_COLOURS[k] for k in ("proven", "ready", "blind")]
    text = cs.attack_map_text(rows, "map.json")
    assert text.index("RED: blind here") < text.index("AMBER") < text.index("GREEN")
    assert "-> cybershield --lab cs-lin-019" in text and "install or start it" in text and "map.json" in text
    rows2, _ = cs.attack_map({}, proofs={}, fired={}, runner=lambda c: _runner(c).replace("cs_honeytoken", "")
                             if c[:2] == ["auditctl", "-l"] else _runner(c))
    assert {r["rule"]: r for r in rows2}["cs-lin-024"]["state"] == "blind"           # its audit rule is not loaded


def test_attack_map_file_is_a_navigator_layer(tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "detection_proofs", lambda cfg, now=None: {})
    monkeypatch.setattr(cs, "recent_detections", lambda cfg, hours=24, now=None: [])
    rows, path = cs.write_attack_map({}, str(tmp_path / "m.json"), runner=_runner)
    layer = json.load(open(path))
    assert layer["domain"] == "enterprise-attack" and layer["techniques"] and rows


def test_list_hides_closed_alerts_but_keeps_their_numbers():
    alerts = [{"entry_digest": "a", "id": "cs-lin-019", "cvss": 8.6, "timestamp": "t3", "title": "x"},
              {"entry_digest": "b", "id": "cs-lin-024", "cvss": 8.4, "timestamp": "t2", "title": "y"},
              {"entry_digest": "c", "id": "cs-lin-001", "cvss": 7.0, "timestamp": "t1", "title": "z"}]
    states = {"b": {"state": "closed", "verdict": "benign"}}
    lines, hidden = cs.queue_lines(alerts, states)
    assert hidden == 1 and [l.split()[0] for l in lines] == ["1", "3"]
    lines, hidden = cs.queue_lines(alerts, states, show_closed=True)
    assert hidden == 0 and "closed/benign" in lines[1]


def test_cli_flags():
    ap_help = open(os.path.join(os.path.dirname(__file__), "..", "linux", "cybershield_linux.py"), encoding="utf-8").read()
    for flag in ('"--prove-it"', '"--proofs"', '"--attack-map"', '"--closed"', '"--network"'):
        assert flag in ap_help


def test_no_terminal_means_nothing_runs(monkeypatch):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    ran, lines = [], []

    def eof(_):
        raise EOFError

    assert cs.prove_it({}, ["cs-lin-001"], ask=eof, out=lines.append, run_one=ran.append) == 2 and not ran
    assert cs.run_lab("cs-lin-001", {}, ask=eof, out=lines.append, run=lambda *a, **k: ran.append(a)) == 2 and not ran


def test_process_accounting_rotation_is_judged_on_the_disk(monkeypatch):
    """Real Mint 22 (2026-12-13): the acct package's daily job runs savelog on /var/log/account/pacct."""
    from tests.test_v416 import _event, _run
    rules = cs.load_sigma_rules("linux")
    hexs = "736176656C6F67"
    acct = "/var/log/account/"
    gz = {"/var/log/account/pacct.0.gz"}
    monkeypatch.setattr(cs.os.path, "exists", lambda p: p in gz)
    daily = (_event(601, 263, "rm", "/usr/bin/rm", "/", [('"/var/log/account//pacct.29.gz"', "DELETE")], hexs, parent=acct)
             + _event(602, 263, "gzip", "/usr/bin/gzip", "/", [('"pacct.0"', "DELETE")], hexs, parent=acct)
             + _event(603, 264, "mv", "/usr/bin/mv", "/", [('"/var/log/account/pacct.new"', "DELETE"),
                                                          ('"/var/log/account/pacct"', "DELETE"),
                                                          ('"/var/log/account/pacct"', "CREATE")], hexs, parent=acct))
    assert _run(daily, rules) == []
    gz.clear()                                                   # compressed copy gone: the archive was lost
    lost = _event(604, 263, "gzip", "/usr/bin/gzip", "/", [('"pacct.0"', "DELETE")], hexs, parent=acct)
    assert [a["id"] for a in _run(lost, rules)] == ["cs-lin-019"]
    rm_live = _event(605, 263, "rm", "/usr/bin/rm", "/", [('"/var/log/account/pacct"', "DELETE")], hexs, parent=acct)
    assert [a["id"] for a in _run(rm_live, rules)] == ["cs-lin-019"]
    mixed = _event(606, 264, "mv", "/usr/bin/mv", "/", [('"/var/log/account/pacct.new"', "DELETE"),
                                                       ('"/var/log/account/pacct"', "DELETE"),
                                                       ('"/var/log/auth.log"', "DELETE")], hexs, parent=acct)
    assert [a["id"] for a in _run(mixed, rules)] == ["cs-lin-019"]
    assert "rotated log lost nothing" in "\n".join(cs.rule_logic_text(next(r for r in rules if r["id"] == "cs-lin-019")))


def test_password_failure_lab_types_a_wrong_password():
    lab = cs.lab_cards()["cs-lin-011"][1]
    assert "sudo -k -S" in lab["cmd"] and "wrong-password" in lab["cmd"]


# ---------------------------------------------------------------- 5.3.2

def test_ephemeral_udp_sockets_are_one_item_per_program(tmp_path, monkeypatch):
    from tests.test_v500 import _host
    monkeypatch.setattr(cs, "_can_name_every_program", lambda: True)          # as with sudo
    root = _host(tmp_path)

    def run(ports):
        def r(cmd):
            if cmd[0] == "ss":
                return "".join(f"{pr} UNCONN 0 0 {a}:{p} 0.0.0.0:* " + (f'users:(("{n}",pid=1,fd=3))' if n else "") + "\n"
                               for pr, a, p, n in ports)
            return ""
        return r
    old = cs.drift_snapshot(root, run([("udp", "0.0.0.0", "34381", "firefox-bin"), ("udp", "0.0.0.0", "54707", None),
                                       ("udp", "0.0.0.0", "5353", "avahi-daemon")]), suid_dirs=())
    new = cs.drift_snapshot(root, run([("udp", "0.0.0.0", "46657", "firefox-bin"), ("udp", "0.0.0.0", "51774", None),
                                       ("udp", "0.0.0.0", "47614", "firefox-bin"), ("udp", "0.0.0.0", "5353", "avahi-daemon")]),
                            suid_dirs=())
    assert [c for c in cs.drift_diff(old, new) if c[1] == "port"] == []            # Firefox picked other random ports
    evil = cs.drift_snapshot(root, run([("udp", "0.0.0.0", "46657", "firefox-bin"), ("udp", "0.0.0.0", "40000", "backdoor"),
                                        ("udp", "0.0.0.0", "5353", "avahi-daemon"), ("udp", "0.0.0.0", "53", "dnsmasq")]),
                             suid_dirs=())
    keys = {c[0]: c[2] for c in cs.drift_diff(new, evil) if c[1] == "port"}
    assert keys == {"port:udp:0.0.0.0:ephemeral:backdoor": "added", "port:udp:0.0.0.0:53": "added"}


def test_late_lab_detections_are_explained_only_with_a_recent_lab(tmp_path):
    siem = tmp_path / "siem.jsonl"
    cfg = {"vault_log": str(tmp_path / "audit.log")}
    siem_path = cs.vault_paths(cfg)["siem"]
    os.makedirs(os.path.dirname(siem_path), exist_ok=True)
    now = cs._utc_epoch("2026-12-13T10:12:00Z")
    with open(siem_path, "w") as f:
        f.write(json.dumps({"timestamp": "2026-12-13T10:07:00Z", "severity": "LAB", "rule_id": None,
                            "title": "Lab exercise LAB-20261213-100500 (started 2026-12-13T10:05:00Z) cs-lin-031 "
                                     "result=detected after 116 s cleanup=OK by mint"}) + "\n")
    assert cs.recent_lab(cfg, now) == "LAB-20261213-100500" and cs.recent_lab(cfg, now + 900) is None
    late = "cybershield-fim: ATTR_REMOVED category=attr path=/tmp/cs-lab flags=i now=- owner=mint context=interactive"
    e, seen = cs.explain_detection(cfg, {"id": "cs-lin-031"}, late, now=now)
    assert e["id"] == "EXP-LAB-LATE" and "LAB-20261213-100500" in seen
    assert cs.explain_detection(cfg, {"id": "cs-lin-031"}, late, now=now + 900) == (None, None)
    other = late.replace("/tmp/cs-lab", "/usr/local/bin/x")
    assert cs.explain_detection(cfg, {"id": "cs-lin-031"}, other, now=now) == (None, None)
    del siem


def test_prove_it_wording_for_one_exercise(monkeypatch):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    lines = []
    cs.prove_it({}, ["cs-lin-011"], assume_yes=True, out=lines.append, run_one=lambda r: 0)
    out = "\n".join(lines)
    assert "1 harmless exercise." in out and "Left out" not in out and "about 1 minute (up to 2" in out


def test_lab_waits_for_the_package_window_only_for_file_monitor_rules(monkeypatch):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    for rule, waits in (("cs-lin-011", False), ("cs-lin-014", True)):
        lines, slept = [], []
        calls = iter([30, 0, 0, 0])
        cs.run_lab(rule, {}, assume_yes=True, timeout=0, out=lines.append, sleep=slept.append,
                   window_left=lambda: next(calls), run=lambda *a, **k: type("R", (), {"returncode": 0, "stdout": ""})(),
                   detections=lambda: [])
        assert any("installation ran" in l for l in lines) is waits


def test_a_snapshot_from_before_5_3_2_compares_in_todays_form():
    """Real case (2026-12-13): the first comparison after installing 5.3.2 must not report Firefox's ports again."""
    it = lambda v: {"cat": "port", "v": v, "exposed": True}          # noqa: E731
    old = {"items": {"port:udp:0.0.0.0:33760": it("firefox-bin"), "port:udp:0.0.0.0:34476": it("firefox-bin"),
                     "port:udp:0.0.0.0:51774": it("?"), "port:udp:0.0.0.0:5353": it("avahi-daemon")}}
    new = {"items": {"port:udp:0.0.0.0:ephemeral:firefox-bin": it("firefox-bin"), "port:udp:0.0.0.0:5353": it("avahi-daemon")}}
    assert cs.drift_diff(old, new, eph=(32768, 60999)) == []
    gone = {"full_procs": True, "items": {"port:udp:0.0.0.0:5353": it("avahi-daemon")}}
    assert [(c[0], c[2]) for c in cs.drift_diff(dict(old, full_procs=True), gone, eph=(32768, 60999))] == [
        ("port:udp:0.0.0.0:ephemeral:firefox-bin", "removed")]


def test_service_snapshots_without_program_names_compare_with_named_ones():
    """Real case (2026-12-13 10:41): the service's snapshot (no program names: no ptrace, no netlink) against one from
    sudo cybershield --changes (names) must not report avahi's sockets as removed, changed and added."""
    it = lambda v: {"cat": "port", "v": v, "exposed": True}          # noqa: E731
    service = {"full_procs": False, "items": {"port:udp:*:5353": it("?"), "port:udp:0.0.0.0:5353": it("?"), "port:udp:0.0.0.0:41000": it("?"),
                         "port:tcp:0.0.0.0:22": it("?")}}
    named = {"full_procs": True, "items": {"port:udp:0.0.0.0:5353": it("avahi-daemon"), "port:udp:[::]:5353": it("avahi-daemon"),
                       "port:udp:0.0.0.0:ephemeral:avahi-daemon": it("avahi-daemon"),
                       "port:udp:[::]:ephemeral:avahi-daemon": it("avahi-daemon"), "port:tcp:0.0.0.0:22": it("sshd")}}
    eph = (32768, 60999)
    assert cs.drift_diff(service, named, eph=eph) == [] and cs.drift_diff(named, service, eph=eph) == []
    later = {"full_procs": False, "items": dict(service["items"], **{"port:tcp:0.0.0.0:4444": it("?")})}
    assert [(c[0], c[2]) for c in cs.drift_diff(service, later, eph=eph)] == [("port:tcp:0.0.0.0:4444", "added")]
    assert cs._sees_programs(named["items"]) and not cs._sees_programs(service["items"])


def test_a_service_snapshot_naming_root_programs_still_cannot_name_them_all(tmp_path):
    """Real case (2026-12-13 10:57): the service named root's own sockets but not avahi's or Spotify's; a snapshot from
    5.3.4 (key "procs") or one without the key is never taken as able to name every program."""
    it = lambda v: {"cat": "port", "v": v, "exposed": True}          # noqa: E731
    service = {"procs": True, "items": {"port:tcp:127.0.0.1:631": it("cupsd"), "port:udp:0.0.0.0:5353": it("?")}}
    sudo = {"full_procs": True, "items": {"port:tcp:127.0.0.1:631": it("cupsd"), "port:udp:0.0.0.0:5353": it("avahi-daemon"),
                                          "port:udp:0.0.0.0:ephemeral:avahi-daemon": it("avahi-daemon"),
                                          "port:udp:0.0.0.0:ephemeral:spotify": it("spotify")}}
    assert cs.drift_diff(service, sudo, eph=(32768, 60999)) == []
    both = dict(sudo, items=dict(sudo["items"], **{"port:udp:0.0.0.0:ephemeral:backdoor": it("backdoor")}))
    assert [c[0] for c in cs.drift_diff(sudo, both, eph=(32768, 60999))] == ["port:udp:0.0.0.0:ephemeral:backdoor"]
    st = tmp_path / "status"
    st.write_text("Name:\tx\nCapEff:\t000001ffffffffff\n")
    assert cs._can_name_every_program(str(st))
    st.write_text("Name:\tx\nCapEff:\t0000000000000004\n")              # CAP_DAC_READ_SEARCH only: the service
    assert not cs._can_name_every_program(str(st))


def test_a_file_that_is_only_an_argument_is_not_run(tmp_path):
    """Real cases (2026-12-09/10): rm, sha256sum and mktemp given a path in /tmp or Downloads were reported as programs
    run from there. Only the program itself, or a script run by an interpreter, counts."""
    from tests.test_v427 import ex, feed
    lin = cs.ProcessLineage(proc=str(tmp_path))
    feed(lin, ex(1796825100, 20, 8000, 7999, "bash", "/usr/bin/bash", "bash"))
    cases = [(8001, "rm", "/usr/bin/rm", "rm -rf /tmp/cybershield-install.CUp5Yz", False),
             (8002, "sha256sum", "/usr/bin/sha256sum", "sha256sum /tmp/tmp.eYBsAp8ZAQ/payload.tar.gz", False),
             (8003, "mktemp", "/usr/bin/mktemp", "mktemp -d /tmp/cybershield-install.XXXXXX", False),
             (8004, "bash", "/usr/bin/bash", "bash -c echo /tmp/x.sh", False),
             (8005, "bash", "/usr/bin/bash", "bash /tmp/x.sh", True),
             (8006, "python3", "/usr/bin/python3.12", "python3 -u /tmp/x.py", True),
             (8007, "x", "/tmp/.x/x", "/tmp/.x/x", True)]
    for i, (pid, comm, exe, title, alerts) in enumerate(cases):
        feed(lin, ex(1796825200 + i, 30 + i, pid, 8000, comm, exe, title))
        out = cs.behaviour_events(lin, pid, proc=str(tmp_path), host="oem")
        assert bool(out) is alerts, title


def test_boot_unlocked_by_an_apt_hook_is_explained_only_during_a_package_run():
    line = "2026-12-08T20:03:40Z oem cybershield-fim: ATTR_REMOVED category=attr path=/boot flags=i now=- owner=root context=interactive"
    e, _ = cs.explain_detection({}, {"id": "cs-lin-031"}, line, package=120)
    assert e["id"] == "EXP-BOOT-APT-HOOK"
    assert cs.explain_detection({}, {"id": "cs-lin-031"}, line, package=0) == (None, None)
    other = line.replace("path=/boot ", "path=/etc/passwd ")
    assert cs.explain_detection({}, {"id": "cs-lin-031"}, other, package=120) == (None, None)


def test_logging_restarted_by_a_package_is_explained_only_then():
    line = ("type=SERVICE_STOP msg=audit(1796760240.1:9): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=unconfined "
            "msg='unit=rsyslog comm=\"systemd\" exe=\"/usr/lib/systemd/systemd\" hostname=? addr=? terminal=? res=success'")
    e, _ = cs.explain_detection({}, {"id": "cs-lin-018"}, line, package=100)
    assert e["id"] == "EXP-PKG-SERVICE-RESTART"
    assert cs.explain_detection({}, {"id": "cs-lin-018"}, line, package=0) == (None, None)


def test_sysstat_retention_is_excluded_by_file():
    rule = next(r for r in cs.load_sigma_rules("linux") if r["id"] == "cs-lin-019")
    pats = [cs._compiled(p) for p in rule["path_exclude"]]
    ok = lambda p: any(x.search(p) for x in pats)          # noqa: E731
    assert ok("/var/log/sysstat/sa30") and ok("/var/log/sysstat/sar09")
    assert not ok("/var/log/sysstat/../auth.log") and not ok("/var/log/sysstat/sa1") and not ok("/var/log/syslog")


# ---------------------------------------------------------------- 5.3.7

def test_history_change_says_how_many_lines_left_and_from_where():
    old = [f"h{i}" for i in range(10)]
    assert cs.history_change(old, old[3:] + ["n1", "n2"]) == (3, 2, "start")          # the shell's own trim
    assert cs.history_change(old, old[:4] + old[6:]) == (2, 0, "middle")              # lines taken out of the middle
    assert cs.history_change(old, old[:7]) == (3, 0, "end")
    assert cs.history_change(old, old[1:5] + old[7:]) == (3, 0, "several places")
    assert cs.history_change(None, old) is None


def test_history_shrink_line_carries_the_counts(tmp_path):
    h = tmp_path / ".bash_history"
    h.write_text("".join(f"cmd {i}\n" for i in range(20)))
    a = {str(h): {"category": "history", "sha256": "a" * 64, "size": 200, "owner": 1000, "link": "", "mtime": 1,
                  "mode": 0o600, "lines": [f"x{i}" for i in range(20)]}}
    b = {str(h): dict(a[str(h)], sha256="b" * 64, size=150, lines=[f"x{i}" for i in range(20) if i not in (8, 9, 10)])}
    lines = cs.fim_diff(a, b)
    assert len(lines) == 1 and "TRUNCATED" in lines[0]
    assert "lines_removed=3 lines_added=0 removed_from=middle" in lines[0]


def test_logrotate_renaming_the_live_log_to_dot_1_is_a_rotation(monkeypatch):
    from tests.test_v416 import _event, _run
    rules = cs.load_sigma_rules("linux")
    monkeypatch.setattr(cs.os.path, "exists", lambda p: p == "/var/log/aide/aide-boot.log.1.gz")
    hexs = "6C6F67726F74617465"
    d = "/var/log/aide/"
    weekly = (_event(701, 264, "logrotate", "/usr/sbin/logrotate", "/", [('"/var/log/aide/aide-boot.log.7.gz"', "DELETE"),
                                                                       ('"/var/log/aide/aide-boot.log.8.gz"', "CREATE")], hexs, parent=d)
              + _event(702, 264, "logrotate", "/usr/sbin/logrotate", "/", [('"/var/log/aide/aide-boot.log"', "DELETE"),
                                                                         ('"/var/log/aide/aide-boot.log.1"', "CREATE")], hexs, parent=d)
              + _event(703, 263, "gzip", "/usr/bin/gzip", "/", [('"/var/log/aide/aide-boot.log.1"', "DELETE")], hexs, parent=d)
              + _event(704, 263, "logrotate", "/usr/sbin/logrotate", "/", [('"/var/log/aide/aide-boot.log.9.gz"', "DELETE")],
                       hexs, parent=d))
    assert _run(weekly, rules) == []
    wiped = _event(705, 263, "rm", "/usr/bin/rm", "/", [('"/var/log/aide/aide-boot.log"', "DELETE")], hexs, parent=d)
    assert [a["id"] for a in _run(wiped, rules)] == ["cs-lin-019"]
    moved = _event(706, 264, "mv", "/usr/bin/mv", "/", [('"/var/log/aide/aide-boot.log"', "DELETE"),
                                                       ('"/tmp/x"', "CREATE")], hexs, parent=d)
    assert [a["id"] for a in _run(moved, rules)] == ["cs-lin-019"]


def test_content_summary_lists_explanations_and_controls(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    new.mkdir()
    (old / "explanations.json").write_text(json.dumps({"explanations": [{"id": "EXP-A", "why": "x"}]}))
    (new / "explanations.json").write_text(json.dumps({"explanations": [{"id": "EXP-A", "why": "y"}, {"id": "EXP-B"}]}))
    (old / "controls.json").write_text(json.dumps({"controls": [{"id": "CTL-A"}]}))
    (new / "controls.json").write_text(json.dumps({"controls": [{"id": "CTL-A"}]}))
    text = "\n".join(cs.content_diff(str(old), str(new))) if isinstance(cs.content_diff(str(old), str(new)), list) \
        else cs.content_diff(str(old), str(new))
    assert "explanations" in text and "EXP-B" in text and "EXP-A" in text
