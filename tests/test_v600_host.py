"""v6.0: deep host analysis from Lynis's nightly report (read, never run: Lynis is GPLv3 and runs as its own program),
with the drift since the previous report; maintenance windows shown on alerts as context, never lowering them."""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

REPORT = """# Lynis Report
lynis_version=3.0.9
report_datetime_start={start}
report_datetime_end={end}
hardening_index={index}
lynis_tests_done=255
warning[]=SSH-7408|SSH option PermitRootLogin is set|PermitRootLogin=yes|text:Set PermitRootLogin to no|
suggestion[]=KRNL-6000|One or more sysctl values differ from the scan profile|kernel.kptr_restrict (exp: 2)|-|
suggestion[]={extra}|Install a PAM module for password strength testing|-|-|
suggestion[]=-|ignored|-|-|
"""


def write(p, end, index, extra):
    p.write_text(REPORT.format(start=end, end=end, index=index, extra=extra))


def test_lynis_report_read_with_drift(tmp_path):
    rep, state = tmp_path / "lynis-report.dat", tmp_path / "state.json"
    write(rep, "2026-12-16 21:30:40", 64, "AUTH-9262")
    now = time.mktime(time.strptime("2026-12-17 10:00:00", "%Y-%m-%d %H:%M:%S"))
    lines, data = cs.lynis_analysis(str(rep), str(state), now=now, runner=lambda c: "inactive")
    text = "\n".join(lines)
    assert data["index"] == 64 and len(data["warnings"]) == 1 and len(data["suggestions"]) == 2
    assert "hardening index 64 / 100" in text and "SSH-7408   SSH option PermitRootLogin is set (PermitRootLogin=yes)" in text
    assert "Fix: Set PermitRootLogin to no" in text and "text:" not in text and "cisofy.com/lynis/controls/TEST-ID/" in text and "WARN" not in text
    write(rep, "2026-12-17 21:30:40", 67, "FILE-6310")
    lines, _ = cs.lynis_analysis(str(rep), str(state), now=now + 86400, runner=lambda c: "inactive")
    text = "\n".join(lines)
    assert "index +3, 1 new finding(s), 1 resolved" in text
    assert "NEW      FILE-6310" in text and "RESOLVED AUTH-9262" in text
    lines, _ = cs.lynis_analysis(str(rep), str(state), now=now + 5 * 86400, runner=lambda c: "inactive")
    assert any("day(s) old" in x for x in lines)


def test_no_report_or_root_only(tmp_path, monkeypatch):
    lines, data = cs.lynis_analysis(str(tmp_path / "none"), str(tmp_path / "s.json"))
    assert data is None and "sudo apt install lynis" in lines[0]
    rep = tmp_path / "r.dat"
    rep.write_text("x")
    monkeypatch.setattr(cs, "lynis_report", lambda path: None)
    lines, _ = cs.lynis_analysis(str(rep), str(tmp_path / "s.json"))
    assert "root only" in lines[0]


def test_an_alert_in_a_maintenance_window_keeps_its_score_and_says_so(tmp_path, monkeypatch):
    cfg = {"vault_log": str(tmp_path / "vault" / "audit.log"), "min_cvss": 7.0,
           "maintenance_file": str(tmp_path / "maintenance.json")}
    now = time.time()
    fmt = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    json.dump({"start": fmt(now - 60), "end": fmt(now + 600), "reason": "kernel update", "by": "mint"},
              open(cfg["maintenance_file"], "w"))
    monkeypatch.setattr(cs, "explain_detection", lambda cfg, al, line: (None, ""))
    monkeypatch.setattr(cs, "matching_exception", lambda cfg, al: None)
    seen = {}
    monkeypatch.setattr(cs, "append_tamper_evident_log", lambda cfg, cvss, sev, mitre, title, alert=None, queue=True:
                        seen.update(title=title, queue=queue, alert=alert))
    cs.process_alert(cfg, {"id": "cs-lin-015", "cvss": 8.1, "severity": "HIGH", "title": "Systemd unit created", "mitre": "T1543.002"})
    assert seen["queue"] is True and "[during maintenance by mint until" in seen["title"]
    assert seen["alert"]["maintenance"] == "mint: kernel update"


def test_findings_this_computer_explains(tmp_path):
    yaml = tmp_path / "suricata.yaml"
    yaml.write_text("af-packet:\n  - interface: enp0s31f6\n")
    up = lambda c: "active"  # noqa: E731
    note = cs.lynis_context("NETW-3015", "enp0s31f6", up, files=(str(yaml),))
    assert "if_promisc:enp0s31f6:Suricata IDS capture:" in note and "/etc/lynis/custom.prf" in note
    assert cs.lynis_context("NETW-3015", "wlp0s20f3", up, files=(str(yaml),)) is None       # not Suricata's: no excuse
    assert cs.lynis_context("NETW-3015", "enp0s31f6", lambda c: "inactive", files=(str(yaml),)) is None
    assert "Wazuh agent" in cs.lynis_context("LOGG-2154", "-", up)
    assert cs.lynis_context("AUTH-9282", "-", up) is None
