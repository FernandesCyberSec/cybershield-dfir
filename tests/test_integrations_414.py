"""v4.14: OpenSnitch, AppArmor/seccomp, file attributes and AI indicators in downloads."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

RULES = os.path.join(os.path.dirname(__file__), "..", "rules", "sigma_rules.json")
SYSLOG = "/var/log/syslog"
SAMPLES = [json.loads(l) for l in open(os.path.join(os.path.dirname(__file__), "samples", "linux_logs.jsonl"), encoding="utf-8") if l.strip()]


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


def _line(note_start):
    return next(s["line"] for s in SAMPLES if s["note"].startswith(note_start))


def _alerts(lines, source, clock=None):
    rules = cs.load_sigma_rules("linux", [RULES])
    corr = cs.AlertCorrelator(clock or Clock())
    out = []
    for line in lines:
        for al in cs.evaluate_sigma_alerts(line, rules, source):
            al = corr.submit(al)
            if al:
                out.append(al)
    return out


def test_ai_api_alert_once_per_program_then_suppressed():
    curl = _line("curl to api.openai.com")
    mal = _line("Hidden program in /tmp")
    out = _alerts([curl, curl, curl, mal, mal], SYSLOG)
    assert [a["id"] for a in out] == ["cs-lin-027", "cs-lin-027"]      # one per program in 10 minutes


def test_denied_burst_per_program():
    deny = _line("A refused connection")
    other = deny.replace('PATH="/usr/bin/curl"', 'PATH="/usr/bin/wget"')
    assert _alerts([deny] * 9 + [other] * 9, SYSLOG) == []
    out = _alerts([deny] * 10, SYSLOG)
    assert len(out) == 1 and out[0]["id"] == "cs-lin-028" and "/usr/bin/curl" in out[0]["details"]


def test_apparmor_denial_once_per_profile():
    avc = _line("AppArmor denial")
    other = avc.replace('profile="/usr/sbin/cupsd"', 'profile="firefox"')
    out = _alerts([avc] * 5 + [other], "/var/log/audit/audit.log")
    assert [a["id"] for a in out] == ["cs-lin-029", "cs-lin-029"]


def test_attribute_lines(tmp_path, monkeypatch):
    flags = {"/root": "i", "/boot": "i", str(tmp_path / "x"): ""}
    old = {"attr:/root": {"category": "attr", "sha256": "i", "size": 0, "owner": 0, "link": "", "flags": "i"},
           "attr:/boot": {"category": "attr", "sha256": "i", "size": 0, "owner": 0, "link": "", "flags": "i"}}
    new = {"attr:/boot": old["attr:/boot"],
           "attr:/tmp/x": {"category": "attr", "sha256": "ia", "size": 0, "owner": 0, "link": "", "flags": "ia"}}
    lines = cs.fim_diff(old, new)
    assert any("ATTR_REMOVED category=attr path=/root flags=i now=-" in l for l in lines)
    assert any("ATTR_ADDED category=attr path=/tmp/x flags=ia" in l for l in lines)
    rules = cs.load_sigma_rules("linux", [RULES])
    ids = sorted(cs.evaluate_sigma_line(l, rules, cs.FIM_LOG)["id"] for l in lines)
    assert ids == ["cs-lin-031", "cs-lin-032"]
    pkg = cs.fim_diff(old, new, package_context=True)
    assert all(cs.evaluate_sigma_line(l, rules, cs.FIM_LOG) is None for l in pkg)
    assert flags                                                   # (kept simple: attributes come from the ioctl below)


def test_file_attributes_on_this_filesystem(tmp_path):
    f = tmp_path / "plain"
    f.write_text("x")
    assert cs.file_attributes(str(f)) in ("", None)              # None on filesystems without flags (tmpfs)
    assert cs.file_attributes(str(tmp_path / "missing")) is None


def test_ai_indicators(tmp_path):
    key = tmp_path / "generator.py"
    key.write_text('API="https://router.huggingface.co/v1"\nTOKEN="hf_' + "a1B2c3D4e5" * 4 + '"\n')
    verdict, found, _ = cs.ai_indicators(str(key))
    assert verdict == "key" and "key:huggingface" in found and "endpoint:huggingface" in found
    script = tmp_path / "agent.sh"
    script.write_text("#!/bin/sh\ncurl -s http://localhost:11434/api/generate -d @prompt.json\n")
    assert cs.ai_indicators(str(script))[0] == "exec-endpoint"
    doc = tmp_path / "notes.md"
    doc.write_text("The API lives at api.openai.com/v1/chat/completions\n")
    assert cs.ai_indicators(str(doc))[0] == ""                    # documentation mentioning an endpoint is fine
    big = tmp_path / "big.bin"
    big.write_bytes(b"\0" * 64)
    assert cs.ai_indicators(str(big), max_bytes=10)[0] == ""


def test_monitor_scans_new_downloads_and_never_logs_the_key(tmp_path):
    dl = tmp_path / "home" / "mint" / "Downloads"
    dl.mkdir(parents=True)
    targets = (("downloads", (str(dl / "*"),)),)
    cfg = {"vault_log": str(tmp_path / "vault" / "a.log")}
    os.makedirs(tmp_path / "vault")
    log = tmp_path / "fim.log"
    mon = cs.FileIntegrityMonitor(cfg, str(log), targets, attrs=())
    mon.scan(force=True)
    secret = "sk-ant-api03-" + "Zz9" * 10
    (dl / "tool.py").write_text(f'KEY="{secret}"\n')
    lines = mon.scan(force=True)
    ai = [l for l in lines if "AI_INDICATORS" in l]
    assert len(ai) == 1 and "verdict=key" in ai[0] and "key:anthropic" in ai[0]
    assert secret not in log.read_text()
    rules = cs.load_sigma_rules("linux", [RULES])
    assert cs.evaluate_sigma_line(ai[0], rules, cs.FIM_LOG)["id"] == "cs-lin-033"
    assert [l for l in mon.scan(force=True) if "AI_INDICATORS" in l] == []    # unchanged file: not scanned again


def test_large_downloads_are_not_hashed(tmp_path, monkeypatch):
    dl = tmp_path / "Downloads"
    dl.mkdir()
    (dl / "big.iso").write_bytes(b"\0" * 2048)
    monkeypatch.setattr(cs, "DOWNLOAD_HASH_MAX", 1024)
    snap = cs.fim_snapshot((("downloads", (str(dl / "*"),)),), attrs=())
    assert snap[str(dl / "big.iso")]["sha256"].startswith("large:2048:")


def test_unchanged_files_keep_their_hash_without_rereading(tmp_path, monkeypatch):
    f = tmp_path / "cron"
    f.write_text("x")
    targets = (("cron", (str(f),)),)
    first = cs.fim_snapshot(targets, attrs=())
    monkeypatch.setattr(cs, "sha256_file", lambda p: (_ for _ in ()).throw(AssertionError("re-hashed")))
    assert cs.fim_snapshot(targets, previous=first, attrs=()) == first


def test_opensnitch_logging_helper(tmp_path, monkeypatch):
    cfg = tmp_path / "default-config.json"
    assert cs.opensnitch_logging(str(cfg)) == "absent"
    cfg.write_text(json.dumps({"Server": {"Address": "unix:///tmp/osui.sock", "LogFile": "/var/log/opensnitchd.log", "Loggers": None},
                               "DefaultAction": "deny"}))
    os.chmod(cfg, 0o600)
    assert cs.opensnitch_logging(str(cfg)) == "off"
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    ok, msg = cs.enable_opensnitch_logging(str(cfg), restart=False)
    data = json.loads(cfg.read_text())
    assert ok and cs.opensnitch_logging(str(cfg)) == "on" and data["DefaultAction"] == "deny"
    assert data["Server"]["Loggers"] == [cs.OPENSNITCH_LOGGER] and oct(os.stat(cfg).st_mode & 0o777) == "0o600"
    assert json.loads(open(str(cfg) + ".before-cybershield").read())["Server"]["Loggers"] is None
    ok, msg = cs.enable_opensnitch_logging(str(cfg), restart=False)
    assert ok and "already" in msg and len(json.loads(cfg.read_text())["Server"]["Loggers"]) == 1


def test_upgrade_baselines_new_categories_instead_of_alerting(tmp_path, monkeypatch):
    """A 4.13 baseline has no attribute or Downloads entries: the first 4.14 scan must not report them all as new."""
    cron = tmp_path / "cron.d"
    cron.mkdir()
    (cron / "job").write_text("x")
    dl = tmp_path / "Downloads"
    dl.mkdir()
    (dl / "old.sh").write_text("#!/bin/sh\ncurl http://localhost:11434/api/generate\n")
    cfg = {"vault_log": str(tmp_path / "vault" / "a.log")}
    os.makedirs(tmp_path / "vault")
    log = tmp_path / "fim.log"
    monkeypatch.setattr(cs, "package_manager_active", lambda *a, **k: False)
    old_mon = cs.FileIntegrityMonitor(cfg, str(log), (("cron", (str(cron / "*"),)),), attrs=())
    old_mon.scan(force=True)                                         # what 4.13 left behind
    data = json.load(open(old_mon.baseline_path))
    data.pop("__meta__")
    open(old_mon.baseline_path, "w").write(json.dumps(data))
    monkeypatch.setattr(cs, "attr_snapshot", lambda p: {"attr:/root": {"category": "attr", "sha256": "i", "size": 0,
                                                                      "owner": 0, "link": "", "flags": "i"}})
    mon = cs.FileIntegrityMonitor(cfg, str(log), (("cron", (str(cron / "*"),)), ("downloads", (str(dl / "*"),))))
    assert mon.scan(force=True) == []                                 # attributes and old downloads: baseline only
    assert "BASELINE categories=attr,downloads" in log.read_text()
    (dl / "new.sh").write_text("#!/bin/sh\ncurl http://localhost:11434/api/generate\n")
    lines = mon.scan(force=True)
    assert any("AI_INDICATORS" in l and "new.sh" in l for l in lines)


def test_opensnitch_duplicates_are_counted_once():
    line = _line("A refused connection")
    copy = "2026-12-08T12:41:02.588741+00:00" + line[len("2026-12-08T12:40:57+00:00"):]   # same event, other syslog stamp
    d = cs.LineDeduper()
    assert d.duplicate(line) is False and d.duplicate(copy) is True
    other = line.replace('SPT="37618"', 'SPT="40000"')
    assert d.duplicate(other) is False                               # another connection (other source port)
    assert d.duplicate("2026-12-08 sshd[1]: Failed password for root") is False


def test_service_sees_the_real_tmp_and_shm():
    unit = open(os.path.join(os.path.dirname(__file__), "..", "linux", "install-linux.sh"), encoding="utf-8").read()
    assert "PrivateTmp=no" in unit and "BindReadOnlyPaths=-/dev/shm" in unit and "ProtectSystem=strict" in unit
