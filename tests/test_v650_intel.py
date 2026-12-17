"""v6.5: threat indicators from local feeds only (lists and STIX 2.1 bundles), matched against every line the service
reads (cs-lin-045), hunted back over the timeline, and exported as STIX 2.1 with sightings. Nothing is looked up online
(GDPR art. 5(1)(c)); ISO/IEC 27001:2022 A.5.7, NIST CSF 2.0 ID.RA-02, NIST SP 800-150."""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

H = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def feeds(tmp_path):
    d = tmp_path / "intel"
    d.mkdir()
    (d / "cert.txt").write_text("# national CERT list\n203.0.113.66\nevil.example.com, phishing kit\n"
                                f"{H.upper()}\nhttps://bad.example.net/payload.sh\nnot an indicator\n2001:DB8::66\n")
    bundle = {"type": "bundle", "id": "bundle--1", "objects": [
        {"type": "indicator", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '198.51.100.9'] OR [domain-name:value = 'c2.example.org']"},
        {"type": "indicator", "pattern_type": "stix", "pattern": "[file:hashes.'SHA-256' = 'aa" + "0" * 62 + "']"},
        {"type": "indicator", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '192.0.2.1' AND network-traffic:dst_port = 22]"},
        {"type": "indicator", "pattern_type": "sigma", "pattern": "title: x"},
        {"type": "indicator", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '192.0.2.77']", "revoked": True},
        {"type": "malware", "name": "x"}]}
    (d / "isac.json").write_text(json.dumps(bundle))
    (d / "README").write_text("not a feed: no .txt or .json\n203.0.113.200\n")
    return d


def test_feeds_are_read_and_only_simple_stix_patterns_used(tmp_path):
    found, notes = cs.load_indicators(str(feeds(tmp_path)))
    assert found["203.0.113.66"] == ("ipv4", "cert") and found["evil.example.com"] == ("domain", "cert")
    assert found[H] == ("sha256", "cert") and found["2001:db8::66"] == ("ipv6", "cert")
    assert found["https://bad.example.net/payload.sh"] == ("url", "cert")
    assert found["198.51.100.9"][1] == "isac" and "c2.example.org" in found and "aa" + "0" * 62 in found
    assert "192.0.2.1" not in found and "192.0.2.77" not in found and "203.0.113.200" not in found
    assert any("2 STIX pattern(s) skipped" in n for n in notes)


def test_a_line_with_an_indicator_raises_cs_lin_045_once_per_window(tmp_path):
    log = tmp_path / "intel.log"
    m = cs.IntelMatcher({}, path=str(feeds(tmp_path)), log=str(log), host="oem", config=lambda: {})
    line = "Dec 17 sshd[9]: Failed password for root from 203.0.113.66 port 22 ssh2"
    assert len(m.check("/var/log/auth.log", line, now=1000)) == 1
    assert m.check("/var/log/auth.log", line, now=1100) == []                       # same value, same log, 10 min
    assert len(m.check("/var/log/auth.log", line, now=1000 + cs.INTEL_REPEAT_SEC)) == 1
    assert m.check(str(log), log.read_text(), now=5000) == []                         # its own log is never checked
    hits = m.check("/var/log/syslog", f"dns query www.Evil.Example.com and file {H} via https://bad.example.net/payload.sh", now=2000)
    assert {re.search(r"value=(\S+)", h).group(1) for h in hits} == {"evil.example.com", H, "https://bad.example.net/payload.sh"}
    rules = cs.load_sigma_rules("linux")
    first = log.read_text().splitlines()[0]
    assert [a["id"] for a in cs.evaluate_sigma_alerts(first, rules, cs.INTEL_LOG)] == ["cs-lin-045"]
    assert "feed=cert" in first and "source=/var/log/auth.log" in first


def test_switched_off_means_no_matching(tmp_path, monkeypatch):
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text("{}")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    cfg = {"vault_log": str(tmp_path / "vault" / "audit.log")}
    ok, msg = cs.set_intel(cfg, False, config_path=str(cfg_file))
    assert ok and json.load(open(cfg_file))["intel_enabled"] is False
    m = cs.IntelMatcher({}, path=str(feeds(tmp_path)), log=str(tmp_path / "i.log"),
                        config=lambda: json.load(open(cfg_file)))
    assert m.check("/var/log/auth.log", "from 203.0.113.66") == []
    assert "switched off" in open(cfg["vault_log"]).read()
    assert "matching OFF" in cs.intel_status(json.load(open(cfg_file)), str(tmp_path / "intel"))[0]


def test_hunt_looks_back_over_the_timeline(tmp_path, monkeypatch):
    d = feeds(tmp_path)
    monkeypatch.setattr(cs, "unified_timeline", lambda cfg, hours, now=None, runner=None: (
        [{"t": 1797526800.0, "source": "journal", "kind": "login", "user": "root", "count": 1, "severity": "",
          "text": "sshd: Accepted password for root from 198.51.100.9 port 4444"}], []))
    out = cs.intel_hunt({}, 168, path=str(d))
    assert "1 match(es)" in out[0] and "198.51.100.9  [isac]" in out[1]
    assert "nothing to hunt" in cs.intel_hunt({}, 24, path=str(tmp_path / "empty"))[0]


def test_stix_export_has_indicators_and_sightings_and_no_private_addresses(tmp_path):
    cfg = {"vault_log": str(tmp_path / "vault" / "audit.log"), "tlp": "TLP:GREEN"}
    os.makedirs(tmp_path / "vault")
    now = time.time()
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 3600))
    with open(cs.vault_paths(cfg)["alerts"], "w") as f:
        for d in ("Failed password for root from 185.220.101.42 port 22", "Failed password for root from 185.220.101.42 port 23",
                  "from 192.168.1.20 (private)", f"file hash {H}"):
            f.write(json.dumps({"timestamp": ts, "id": "cs-lin-003", "title": "SSH brute force", "details": d}) + "\n")
    out = tmp_path / "bundle.json"
    ok, msg = cs.stix_export(cfg, str(out), now=now, intel=str(feeds(tmp_path)))
    assert ok and "2 indicator(s)" in msg
    b = json.load(open(out))
    assert b["type"] == "bundle" and b["id"].startswith("bundle--") and "spec_version" not in b
    inds = [o for o in b["objects"] if o["type"] == "indicator"]
    sigs = [o for o in b["objects"] if o["type"] == "sighting"]
    pats = {o["pattern"] for o in inds}
    assert pats == {"[ipv4-addr:value = '185.220.101.42']", f"[file:hashes.'SHA-256' = '{H}']"}
    for o in inds:
        assert {"spec_version", "id", "created", "modified", "pattern", "pattern_type", "valid_from"} <= set(o)
        assert o["object_marking_refs"] == [cs.STIX_TLP["TLP:GREEN"]]
    types = {o["pattern"].split(":")[0]: o["indicator_types"] for o in inds}
    assert types["[file"] == ["malicious-activity"] and types["[ipv4-addr"] == ["anomalous-activity"]   # in a feed or not
    ip_sig = next(s for s in sigs if s["sighting_of_ref"] == next(o["id"] for o in inds if "ipv4" in o["pattern"]))
    assert ip_sig["count"] == 2 and ip_sig["first_seen"].endswith("Z")
    assert oct(os.stat(out).st_mode & 0o777) == "0o600"


def test_a_feed_added_after_the_service_started_is_picked_up(tmp_path):
    d = tmp_path / "intel"
    d.mkdir()
    m = cs.IntelMatcher({}, path=str(d), log=str(tmp_path / "intel.log"), config=lambda: {})
    line = "connection from 203.0.113.66"
    assert m.check("/var/log/syslog", line, now=1000) == []                  # no feed yet
    (d / "lab.txt").write_text("203.0.113.66\n")
    t = {"now": m.last_check + 1}
    assert m.check("/var/log/syslog", line, now=1001, clock=lambda: t["now"]) == []      # before the reload interval
    t["now"] = m.last_check + cs.INTEL_RELOAD_SEC + 1
    assert len(m.check("/var/log/syslog", line, now=1002, clock=lambda: t["now"])) == 1
