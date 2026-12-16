"""v4.20: RTC check, glossary, guided lab exercises."""
import json
import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402


def test_rtc_in_local_time_is_flagged(tmp_path):
    st, name, detail = cs.rtc_check(runner=lambda c: "yes\n", epoch_path=str(tmp_path / "none"))
    assert (st, name) == ("WARN", "Hardware clock (RTC)") and "set-local-rtc 0" in detail


def test_rtc_drift(tmp_path):
    epoch = tmp_path / "since_epoch"
    epoch.write_text("1000000\n")
    assert cs.rtc_check(runner=lambda c: "no", epoch_path=str(epoch), now=1000030)[0] == "OK"
    st, _, detail = cs.rtc_check(runner=lambda c: "no", epoch_path=str(epoch), now=1000600)
    assert st == "WARN" and "600 s behind" in detail and "hwclock --systohc" in detail
    assert cs.rtc_check(runner=lambda c: "no", epoch_path=str(tmp_path / "none"))[:2] == ("OK", "Hardware clock (RTC)")
    assert cs.rtc_check(runner=lambda c: "", epoch_path=str(tmp_path / "none"))[0] == "WARN"


def test_glossary_terms_are_complete_and_cite_known_provisions():
    terms = cs.load_glossary()
    assert len(terms) >= 40 and len({t["term"] for t in terms}) == len(terms)
    refs = cs.load_references()["refs"]
    known = set(refs) if isinstance(refs, dict) else {r["id"] for r in refs}
    for t in terms:
        assert t["definition"] and t["in_cybershield"] and set(t["refs"]) <= known, t["term"]
    text = cs.glossary_text("custody", "PT")
    assert "CHAIN OF CUSTODY" in text and "ISO/IEC 27037:2012 6.1" in text and "not part of the evidence" in text
    assert "No glossary term matches" in cs.glossary_text("zzzz")


CARDS = {"cs-lin-014": {"lab": {"cmd": "echo create", "expect": "cs-lin-014", "cleanup": "echo undo"}},
         "cs-lin-001": {"lab": {"cmd": "sudo true", "expect": "cs-lin-001", "cleanup": ""}},
         "cs-lin-002": {"what": "no lab"}}


class Clock:
    def __init__(self, t=1_800_000_000):
        self.t = t

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


def _lab(monkeypatch, detections, ask="RUN", fail_cmd=False, interrupt=False, window=None):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    clock, calls, out = Clock(), [], []

    def run(cmd, check=False, **kw):
        calls.append(cmd)
        if interrupt and cmd[:2] == ["bash", "-c"] and cmd[2] == "echo create":
            raise KeyboardInterrupt
        return types.SimpleNamespace(returncode=1 if fail_cmd and cmd[2:] == ["echo create"] else 0,
                                     stdout="Lab LAB-x recorded; 1 alert(s) closed as benign.\n" if "--lab-record" in cmd else "")
    window = iter(window or [0])
    code = cs.run_lab("cs-lin-014", {}, cards=CARDS, run=run, ask=lambda p: ask, detections=lambda: detections(clock),
                      sleep=clock.sleep, now=clock.now, out=out.append, timeout=30, window_left=lambda: next(window, 0))
    return code, calls, "\n".join(out)


def test_lab_detects_cleans_up_and_records(monkeypatch):
    stamp = lambda c: cs.datetime.fromtimestamp(c.t, cs.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    code, calls, text = _lab(monkeypatch, lambda c: [{"rule_id": "cs-lin-014", "timestamp": stamp(c), "cvss": 6.5,
                                                      "title": "Cron Job Created or Modified"}])
    assert code == 0 and "DETECTED: cs-lin-014" in text and "Cleanup: OK" in text
    assert calls[0] == ["bash", "-c", "echo create"] and calls[1] == ["bash", "-c", "echo undo"]
    spec = calls[2][-1]
    assert calls[2][0] == "sudo" and calls[2][-2] == "--lab-record" and cs.LAB_RECORD_RE.match(spec)
    assert "result=detected after 0 s cleanup=OK" in spec and "1 alert(s) closed as benign" in text


def test_lab_waits_for_the_package_window(monkeypatch):
    """Found on 2026-12-08: a lab right after installing CyberShield was not detected (context=package-manager)."""
    stamp = lambda c: cs.datetime.fromtimestamp(c.t, cs.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    code, calls, text = _lab(monkeypatch, lambda c: [{"rule_id": "cs-lin-014", "timestamp": stamp(c)}], window=[25, 15, 5, 0])
    assert code == 0 and "context=package-manager" in text and "Until 25 s from now" in text


def test_unowned_cron_job_during_a_package_run_still_alerts():
    new = {"/etc/cron.d/evil": {"category": "cron", "size": 9, "sha256": "ab" * 32, "owner": 0},
           "/etc/cron.d/pkg": {"category": "cron", "size": 9, "sha256": "cd" * 32, "owner": 0},
           "/etc/systemd/system/x.service": {"category": "systemd", "size": 9, "sha256": "ef" * 32, "owner": 0}}
    lines = cs.fim_diff({}, new, package_context=True, owned=lambda p: p.endswith("/pkg"))
    ctx = {l.split(" path=")[1].split(" ")[0]: l.rsplit("context=", 1)[1] for l in lines}
    assert ctx == {"/etc/cron.d/evil": "package-script", "/etc/cron.d/pkg": "package-manager",
                   "/etc/systemd/system/x.service": "package-script"}          # systemd too since 5.6.15
    rule = next(r for r in cs.load_sigma_rules("linux") if r["id"] == "cs-lin-014")
    assert "context=package-manager" in rule["keywords_exclude"] and "context=package-script" not in rule["keywords_exclude"]


def test_lab_not_detected_still_cleans_up(monkeypatch):
    old = [{"rule_id": "cs-lin-014", "timestamp": "2020-01-01T00:00:00Z"}]           # an older detection does not count
    code, calls, text = _lab(monkeypatch, lambda c: old)
    assert code == 1 and "NOT DETECTED within 30 s" in text and ["bash", "-c", "echo undo"] in calls
    assert "result=not detected cleanup=OK" in calls[-1][-1]


def test_lab_interrupted_still_cleans_up(monkeypatch):
    code, calls, text = _lab(monkeypatch, lambda c: [], interrupt=True)
    assert "Interrupted" in text and ["bash", "-c", "echo undo"] in calls and "--lab-record" in calls[-1]


def test_lab_refusals(monkeypatch):
    code, calls, text = _lab(monkeypatch, lambda c: [], ask="no")
    assert code == 2 and calls == [] and "nothing was run" in text
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    out = []
    assert cs.run_lab("cs-lin-014", {}, cards=CARDS, out=out.append) == 2 and "normal user" in out[0]
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cs.run_lab("cs-lin-002", {}, cards=CARDS, out=out.append) == 2 and "No lab for" in out[-1]
    assert "cs-lin-014" in cs.lab_list(CARDS) and "cs-lin-002" not in cs.lab_list(CARDS)


def test_lab_record_closes_the_exercise_alerts(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    os.makedirs(tmp_path / "v")
    cfg = {"vault_log": str(tmp_path / "v" / "a.log")}
    t0 = int(cs.time.time()) - 5
    cs.process_alert(cfg, {"id": "cs-lin-014", "cvss": 6.5, "severity": "MEDIUM", "title": "Cron Job Created or Modified"})
    cs.process_alert(cfg, {"id": "cs-lin-001", "cvss": 4.0, "severity": "MEDIUM", "title": "Privileged Sudo Command Execution",
                           "log": "sudo: mint : COMMAND=/usr/bin/python3 cybershield_linux.py --lab-record END|cs-lin-014|..."})
    cs.process_alert(cfg, {"id": "cs-lin-001", "cvss": 4.0, "severity": "MEDIUM", "title": "Privileged Sudo Command Execution",
                           "log": "sudo: mint : COMMAND=/usr/bin/apt update"})
    assert cs.lab_record(cfg, "END|cs-lin-014|LAB-20261208-200000|1|x;rm -rf /", sleep=lambda s: None)[0] is False
    ok, msg = cs.lab_record(cfg, f"END|cs-lin-014|LAB-20261208-200000|{t0}|result=detected after 3 s cleanup=OK",
                            sleep=lambda s: None)
    assert ok and "2 alert(s) closed as benign" in msg                         # the exercise and its own sudo, not apt
    states = cs.alert_states(cfg)
    assert sorted(v["state"] for v in states.values()) == ["closed", "closed"]
    vault = open(cfg["vault_log"]).read()
    assert "Lab exercise LAB-20261208-200000 (started" in vault and "verdict=benign: lab exercise LAB-20261208-200000" in vault
    siem = [json.loads(l) for l in open(cs.vault_paths(cfg)["siem"])]
    assert all(r["severity"] != "LAB" or r["rule_id"] is None for r in siem)
    assert "LAB" in cs.RECORD_SEVERITIES
