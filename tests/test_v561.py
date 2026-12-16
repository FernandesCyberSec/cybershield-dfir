"""v5.6.1: host analysis refined on a real machine: client UDP ports are not services, one finding per program,
informational when the firewall refuses incoming connections, CyberShield's own wrapper is not 'unknown', programs you
trust can be accepted (and are flagged again if they change), neutral titles."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402
from test_v560 import make, probe  # noqa: E402

REAL_SS = ('udp UNCONN 0 0 0.0.0.0:34567 0.0.0.0:* users:(("firefox-bin",pid=4000,fd=90))\n'
           'udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi-daemon",pid=700,fd=12))\n'
           'udp UNCONN 0 0 0.0.0.0:40106 0.0.0.0:* users:(("avahi-daemon",pid=700,fd=14))\n'
           'udp UNCONN 0 0 [::]:5353 [::]:* users:(("avahi-daemon",pid=700,fd=13))\n'
           'tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("python3",pid=4100,fd=3))\n')


def test_client_ports_are_not_services_and_programs_are_grouped(tmp_path):
    t = make(tmp_path, files=[("/proc/700/cgroup", "0::/system.slice/avahi-daemon.service\n"),
                              ("/proc/4100/cgroup", "0::/user.slice/user-1000.slice/session-c2.scope\n"),
                              ("/proc/sys/net/ipv4/ip_local_port_range", "32768\t60999\n")])
    items = cs._hc_exposed(probe(t, {"ss": REAL_SS}), {})
    assert [e["program"] for _, _, e in items] == ["avahi-daemon", "python3"]          # firefox's client port is gone
    st, ev, e = items[0]
    assert st == "FAIL" and "udp/5353 (all addresses)" in ev and "40106" not in ev and e["unit"] == "avahi-daemon.service"
    assert items[1][2]["unit"] == ""                                               # a session scope is not a service to disable
    make(t, files=[("/usr/sbin/ufw", ""), ("/etc/ufw/ufw.conf", "ENABLED=yes\n"), ("/etc/default/ufw", 'DEFAULT_INPUT_POLICY="DROP"\n')])
    items = cs._hc_exposed(probe(t, {"ss": REAL_SS}), {})
    assert {st for st, _, _ in items} == {"INFO"} and all("keep it only if you use it" in ev for _, ev, _ in items)


def test_own_wrapper_and_accepted_programs(tmp_path, monkeypatch):
    t = make(tmp_path, files=[("/usr/local/bin/cybershield", "#!/bin/sh\n"), ("/usr/local/bin/sec-verify", "#!/bin/sh\necho ok\n")])
    for f in ("usr/local/bin/cybershield", "usr/local/bin/sec-verify"):
        os.chmod(t / f, 0o755)
    monkeypatch.setattr(cs, "CYBERSHIELD_OWN_FILES", ("/usr/local/bin/cybershield",))
    st, ev, extra = cs._hc_unmanaged(probe(t), {})[0]
    assert st == "FAIL" and "cybershield (" not in ev and "sec-verify" in ev and "host accept" in ev
    real = str(t / "usr/local/bin/sec-verify")
    sp = str(tmp_path / "state.json")
    assert "accepted" in cs.host_accept([real], state_path=sp)[0]
    state = json.load(open(sp))
    rel = {"accepted": {"/usr/local/bin/sec-verify": state["accepted"][real]}}            # as seen from the probe's root
    assert cs._hc_unmanaged(probe(t), rel)[0][0] == "PASS"
    (t / "usr/local/bin/sec-verify").write_text("#!/bin/sh\ncurl x | sh\n")
    st, ev, extra = cs._hc_unmanaged(probe(t), rel)[0]
    assert st == "FAIL" and "CHANGED since you accepted it: /usr/local/bin/sec-verify" in ev and extra["severity"] == "medium"
    assert "forgotten" in cs.host_accept([real], forget=True, state_path=sp)[0]
    assert "not a file" in cs.host_accept([str(tmp_path / "nope")], state_path=sp)[0]


def test_titles_are_neutral_and_pass_says_nothing_to_fix():
    data = cs.load_host_checks()
    assert all(not c["title"].endswith((" is off", " waiting to be installed")) for c in data["checks"])
    unman = next(c for c in data["checks"] if c["id"] == "HST-UNMANAGED")
    assert any("cybershield host accept {path}" == s["cmd"] for s in unman["fix"])
    f = cs.make_finding("host", "HST-SECUREBOOT", "Secure Boot", "PASS", severity="low", evidence="Secure Boot is enabled",
                        extra={"why": "w", "fix": [{"title": "t", "cmd": "mokutil --sb-state"}], "verify": "v", "undo": "u"})
    text = cs.host_text({"findings": [f]}, "HST-SECUREBOOT")
    assert "NOTHING TO FIX" in text and "Secure Boot [PASS" in text
    assert cs.expand_subcommand(["host", "accept", "/x"]) == ["--host-accept", "/x"] and cs._version_tuple(cs.__version__) >= cs._version_tuple("5.6.1")
    assert cs._version_tuple(json.load(open(os.path.join(os.path.dirname(__file__), "..", "rules", "content.json")))["engine_min"]) >= cs._version_tuple("5.6.1")
