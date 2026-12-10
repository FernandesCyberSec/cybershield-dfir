"""v5.0: explained detections (package, installer, maintenance window), the risk register counting only the triage
queue, and --top telling queued, explained, excepted and below-threshold detections apart."""
import json
import re
import time
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

EXP = cs.load_explanations()
RULES = {r["id"] for r in cs.load_sigma_rules("linux")}
WINDOW = {"start": "2026-12-09T10:00:00Z", "end": "2026-12-09T11:00:00Z", "reason": "moving logs to the encrypted volume",
          "by": "mint"}

RELOAD = 'type=CONFIG_CHANGE msg=audit(1765150326.1:5): auid=1000 ses=3 op=remove_rule key="cs_logwipe" list=4 res=1'
DISABLED = 'type=CONFIG_CHANGE msg=audit(1765150326.1:6): auid=1000 ses=3 op=set audit_enabled=0 old=1 res=1'
INSTALLER = ('2026-12-09T10:00:00Z oem cybershield-behaviour: EXEC_FROM_DOWNLOAD path="/tmp/cybershield-install.Ab12Cd/install.sh" '
             'where=temporary age=1s')
DROPPER = '2026-12-09T10:00:00Z oem cybershield-behaviour: EXEC_FROM_DOWNLOAD path="/tmp/.x/payload" where=temporary age=1s'


# ---------------------------------------------------------------- content

def test_explanations_are_valid_narrow_and_shipped():
    assert cs.explanation_problems(EXP, RULES) == []
    assert len(EXP["explanations"]) >= 4
    for e in EXP["explanations"]:
        assert "<" not in e["check"]                             # commands as they run, no placeholders
        assert e["window"] != "always" or e.get("line_all") or all(x.startswith('exe="/') for x in e["line_any"])
    assert "explanations.json" in cs.CONTENT_NAMES
    repo = os.path.join(os.path.dirname(__file__), "..")
    for f in ("tools/content_pack.py", "tools/build_linux_installer.sh", "linux/install-linux.sh"):
        assert "explanations.json" in open(os.path.join(repo, f), encoding="utf-8").read()


def test_explanation_problems_catch_mistakes():
    bad = {"explanations": [{"id": "x", "rules": ["cs-lin-999"], "window": "always", "title": "t", "why": "w"},
                            {"id": "EXP-A", "rules": [], "window": "package", "title": "t", "why": "w", "check": "c",
                             "line_any": "not a list"}]}
    text = " | ".join(cs.explanation_problems(bad, RULES))
    for part in ("id must be EXP", "missing check", "needs line_all", "unknown rule cs-lin-999", "non-empty list",
                 "line_any must be a list"):
        assert part in text


# ---------------------------------------------------------------- matching

def test_audit_reload_explained_only_in_a_package_window():
    e, seen = cs.explain_detection({}, {"id": "cs-lin-021"}, RELOAD, package=120, maintenance=False)
    assert e["id"] == "EXP-AUDIT-RELOAD" and "installer" in seen
    assert cs.explain_detection({}, {"id": "cs-lin-021"}, RELOAD, package=0, maintenance=False) == (None, None)
    # turning auditing off is never explained, even during an installation
    assert cs.explain_detection({}, {"id": "cs-lin-021"}, DISABLED, package=120, maintenance=False) == (None, None)


def test_installer_extract_needs_its_own_folder():
    e, _ = cs.explain_detection({}, {"id": "cs-lin-037"}, INSTALLER, package=60, maintenance=False)
    assert e["id"] == "EXP-INSTALLER-EXTRACT"
    assert cs.explain_detection({}, {"id": "cs-lin-037"}, DROPPER, package=60, maintenance=False) == (None, None)


def test_log_cleaning_explained_only_in_a_declared_window():
    e, seen = cs.explain_detection({}, {"id": "cs-lin-019"}, "type=SYSCALL key=\"cs_logwipe\"", package=0, maintenance=WINDOW)
    assert e["id"] == "EXP-MAINT-LOGS" and "moving logs" in seen and "mint" in seen
    assert cs.explain_detection({}, {"id": "cs-lin-019"}, "key=\"cs_logwipe\"", package=300, maintenance=False) == (None, None)
    assert cs.explain_detection({}, {"id": "cs-lin-004"}, "anything", package=300, maintenance=WINDOW) == (None, None)


def test_active_maintenance_reads_the_window(tmp_path):
    p = tmp_path / "maintenance.json"
    cfg = {"maintenance_file": str(p)}
    assert cs.active_maintenance(cfg) is None
    p.write_text(json.dumps(WINDOW))
    assert cs.active_maintenance(cfg, now=cs._utc_epoch("2026-12-09T10:30:00Z"))["by"] == "mint"
    assert cs.active_maintenance(cfg, now=cs._utc_epoch("2026-12-09T11:00:01Z")) is None
    p.write_text("not json")
    assert cs.active_maintenance(cfg) is None


@pytest.mark.skipif(os.geteuid() != 0, reason="declaring a window needs root")
def test_set_and_end_maintenance(tmp_path):
    cfg = {"vault_log": str(tmp_path / "a.log"), "maintenance_file": str(tmp_path / "m.json")}
    assert not cs.set_maintenance(cfg, 300, "a long enough reason")[0]
    assert not cs.set_maintenance(cfg, 30, "short")[0]
    ok, msg = cs.set_maintenance(cfg, 30, "moving logs to the encrypted volume")
    assert ok and "--maintenance 0" in msg and cs.active_maintenance(cfg)["reason"].startswith("moving logs")
    assert "Maintenance window" in open(tmp_path / "a.log").read()
    assert cs.end_maintenance(cfg)[0] and cs.active_maintenance(cfg) is None
    assert "closed early" in open(tmp_path / "a.log").read()


def test_set_maintenance_refused_without_root(monkeypatch, tmp_path):
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    ok, msg = cs.set_maintenance({"maintenance_file": str(tmp_path / "m.json")}, 30, "moving logs to the encrypted volume")
    assert not ok and "sudo cybershield --maintenance" in msg


# ---------------------------------------------------------------- the pipeline

def _cfg(tmp_path):
    return {"vault_log": str(tmp_path / "audit.log"), "min_cvss": 7.0, "maintenance_file": str(tmp_path / "m.json"),
            "exceptions_file": str(tmp_path / "exc.json")}


def test_explained_detection_is_sealed_but_not_queued(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(cs, "package_window_left", lambda now=None, logs=None: 90)
    alert = {"id": "cs-lin-021", "cvss": 8.8, "severity": "HIGH", "mitre": "T1562.012", "title": "Audit Rules Removed",
             "_line": RELOAD}
    cs.process_alert(cfg, alert)
    siem = [json.loads(l) for l in open(tmp_path / "cybershield-siem.jsonl")]
    assert len(siem) == 1 and "[explained: EXP-AUDIT-RELOAD" in siem[0]["title"]
    assert not os.path.exists(tmp_path / "cybershield-alerts.jsonl") and cs.all_alerts(cfg) == []
    assert "explained: EXP-AUDIT-RELOAD" in open(tmp_path / "audit.log").read()     # in the sealed chain too
    # the same event with auditing switched off goes to the queue
    cs.process_alert(cfg, dict(alert, _line=DISABLED))
    assert [a["id"] for a in cs.all_alerts(cfg)] == ["cs-lin-021"]
    top = cs.top_report(cfg, 5, 1)
    assert "explained" in top and "coincided with an authorised activity" in top
    rep = cs.explained_report(cfg, 1)
    assert "EXP-AUDIT-RELOAD" in rep and "Why it is benign:" in rep and "Check it yourself: sudo auditctl -l" in rep


def test_below_threshold_is_marked_not_queued(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    monkeypatch.setattr(cs, "package_window_left", lambda now=None, logs=None: 0)
    cs.process_alert(cfg, {"id": "cs-lin-037", "cvss": 6.0, "severity": "MEDIUM", "mitre": "T1204.002",
                           "title": "Program Run From Downloads", "_line": DROPPER})
    assert cs.all_alerts(cfg) == [] and "not queued" in cs.top_report(cfg, 5, 1)
    assert cs.detections_by_rule(cfg) == {}                     # evidence, but not a risk you cannot triage


def test_risk_register_counts_the_queue_per_rule(tmp_path, monkeypatch):
    now = cs._utc_epoch("2026-12-09T12:00:00Z")
    alerts = [{"id": "cs-lin-037", "timestamp": "2026-12-08T10:00:00Z", "entry_digest": "a"},
              {"id": "cs-lin-037", "timestamp": "2026-12-08T10:00:00Z", "entry_digest": "b"},   # same second: once
              {"id": "cs-lin-037", "timestamp": "2026-12-08T11:00:00Z", "entry_digest": "c"},
              {"id": "cs-lin-003", "timestamp": "2026-06-01T10:00:00Z", "entry_digest": "old"},  # outside 90 days
              {"id": "cs-lin-003", "timestamp": "2026-12-08T12:00:00Z", "entry_digest": "d"}]
    monkeypatch.setattr(cs, "all_alerts", lambda cfg: [dict(a) for a in alerts])
    monkeypatch.setattr(cs, "alert_states", lambda cfg: {"d": {"state": "closed", "verdict": "benign"}})
    det = cs.detections_by_rule({}, now=now)
    assert det == {"cs-lin-037": (2, 0)}
    data = cs.load_controls()
    res = [(c, "PASS", "") for c in data["controls"]]
    rows = cs.risk_register(res, det, data)
    ransom = next(r for sc, r in rows if sc["id"] == "RSK-RANSOMWARE")
    assert ransom["by_rule"] == {"cs-lin-037": 2}
    text = cs.risk_text(rows, res)
    assert "2 queued alert(s)" in text and "cs-lin-037 ×2" in text and "cybershield --list 50" in text


def test_cli_flags_exist():
    ap_help = os.popen(f"{sys.executable} {cs.__file__} --help").read()
    assert "--maintenance" in ap_help and "--explained" in ap_help


# ---------------------------------------------------------------- what changed, explained

def _host(tmp_path, members="mint", extra_user=None, suid=False, autostart=False):
    root = tmp_path / "root"
    (root / "etc/sudoers.d").mkdir(parents=True, exist_ok=True)
    users = "root:x:0:0:root:/root:/bin/bash\nmint:x:1000:1000::/home/mint:/bin/bash\n" + (extra_user or "")
    (root / "etc/passwd").write_text(users)
    (root / "etc/group").write_text(f"root:x:0:\nsudo:x:27:{members}\nusers:x:100:mint\n")
    (root / "etc/sudoers").write_text("root ALL=(ALL:ALL) ALL\n")
    (root / "usr/bin").mkdir(parents=True, exist_ok=True)
    (root / "usr/bin/ls").write_text("plain")
    if suid:
        p = root / "usr/bin/helper"
        p.write_text("suid")
        os.chmod(p, 0o4755)
    if autostart:
        (root / "home/mint/.config/autostart").mkdir(parents=True, exist_ok=True)
        (root / "home/mint/.config/autostart/update.desktop").write_text("[Desktop Entry]\nExec=/tmp/.u\n")
    return str(root)


def _runner(ports=(), packages=("bash\t5.2",)):
    def run(cmd):
        if cmd[0] == "ss":
            return "".join(f"tcp LISTEN 0 128 {a}:{p} 0.0.0.0:* users:((\"{n}\",pid=1,fd=3))\n" for a, p, n in ports)
        if cmd[:2] == ["dpkg-query", "-W"]:
            return "".join(p + "\n" for p in packages)
        return ""
    return run


def test_snapshot_reads_accounts_groups_sudo_suid_ports(tmp_path):
    root = _host(tmp_path, suid=True, autostart=True)
    snap = cs.drift_snapshot(root, _runner([("0.0.0.0", "22", "sshd"), ("127.0.0.1", "631", "cupsd")]), suid_dirs=("/usr/bin",))
    it = snap["items"]
    assert it["account:mint"]["v"].startswith("uid=1000") and it["group:sudo"]["v"] == "mint"
    assert "group:users" not in it                                   # only privileged groups
    assert "sudoers:/etc/sudoers" in it and "suid:/usr/bin/helper" in it and "suid:/usr/bin/ls" not in it
    assert "autostart:/home/mint/.config/autostart/update.desktop" in it
    assert it["port:tcp:0.0.0.0:22"]["exposed"] is True and it["port:tcp:127.0.0.1:631"]["exposed"] is False
    assert it["package:bash"]["v"] == "5.2"


def test_diff_and_explanations(tmp_path):
    old = cs.drift_snapshot(_host(tmp_path), _runner(), suid_dirs=("/usr/bin",))
    new = cs.drift_snapshot(_host(tmp_path, members="mint,support",
                                  extra_user="support:x:1001:1001::/home/support:/bin/bash\n_svc:x:120:120::/nonexistent:/usr/sbin/nologin\n",
                                  suid=True), _runner([("0.0.0.0", "4444", "nc"), ("127.0.0.1", "8080", "dev")],
                                                     ("bash\t5.3", "newpkg\t1.0")), suid_dirs=("/usr/bin",))
    changes = cs.drift_diff(old, new)
    keys = {k: c for k, _, c, _, _ in changes}
    assert keys["group:sudo"] == "changed" and keys["account:support"] == "added" and keys["port:tcp:0.0.0.0:4444"] == "added"
    t = time.time()
    dpkg = [(t, "upgrade", "bash"), (t, "install", "newpkg")]
    ex = {c[0]: (v, w) for c, v, w in cs.explain_changes(changes, t - 3600, t, dpkg, [], [], {"/usr/bin/helper": "newpkg"})}
    assert ex["package:bash"][0] == "explained" and "upgrade bash" in ex["package:bash"][1]
    assert ex["suid:/usr/bin/helper"][0] == "explained" and "newpkg" in ex["suid:/usr/bin/helper"][1]
    assert ex["account:_svc"][0] == "explained" and "system account" in ex["account:_svc"][1]
    assert ex["account:support"][0] == "unexplained" and ex["group:sudo"][0] == "unexplained"
    assert ex["port:tcp:0.0.0.0:4444"][0] == "unexplained" and ex["port:tcp:127.0.0.1:8080"][0] == "info"
    lines = cs.drift_lines(cs.explain_changes(changes, t - 3600, t, dpkg, [], [], {"/usr/bin/helper": "newpkg"}), host="oem")
    cats = {re.search(r"category=(\w+)", l).group(1) for l in lines}
    assert cats == {"account", "group", "port"}
    rules = cs.load_sigma_rules("linux")
    assert all([a["id"] for a in cs.evaluate_sigma_alerts(l, rules, "/var/log/cybershield/behaviour.log")] == ["cs-lin-039"] for l in lines)


def test_maintenance_window_explains_or_asks_to_confirm(tmp_path):
    old = cs.drift_snapshot(_host(tmp_path), _runner(), suid_dirs=())
    new = cs.drift_snapshot(_host(tmp_path, members="mint,docker-user"), _runner(), suid_dirs=())
    changes = cs.drift_diff(old, new)
    mtime = new["items"]["group:sudo"]["mtime"]
    inside = {"start": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mtime - 60)),
              "end": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mtime + 600)), "reason": "adding a user", "by": "mint"}
    (v, why), = [(v, w) for c, v, w in cs.explain_changes(changes, mtime - 3600, mtime + 10, [], [], [inside], {})]
    assert v == "explained" and "adding a user" in why
    earlier = dict(inside, start="2000-01-01T00:00:00Z", end="2000-01-01T01:00:00Z")
    (v, _), = [(v, w) for c, v, w in cs.explain_changes(changes, mtime - 3600, mtime + 10, [], [], [earlier], {})]
    assert v == "unexplained"


def test_run_drift_baseline_then_report(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    written = []
    monkeypatch.setattr(cs, "write_behaviour", lambda lines, path=None: written.extend(lines))
    monkeypatch.setattr(cs, "dpkg_activity", lambda a, b, logs=None: [])
    monkeypatch.setattr(cs, "installer_activity", lambda a, b, log=None: [])
    root = _host(tmp_path)
    prev, ex = cs.run_drift(cfg, root, _runner(), now=1000.0)
    assert prev is None and ex == [] and "Baseline taken" in cs.changes_text(prev, ex)
    root = _host(tmp_path, members="mint,support")
    prev, ex = cs.run_drift(cfg, root, _runner(), now=2000.0)
    text = cs.changes_text(prev, ex)
    assert prev == 1000.0 and "1 unexplained" in text and "[UNEXPLAINED] group" in text and "before: mint" in text
    assert "after:  mint,support" in text and "T1098" in text and "check: getent group sudo" in text
    assert len(written) == 1 and "category=group" in written[0]
    assert len(os.listdir(tmp_path / "snapshots")) == 2


def test_dpkg_and_installer_logs_are_parsed(tmp_path):
    t = time.mktime(time.strptime("2026-12-09 10:00:00", "%Y-%m-%d %H:%M:%S"))
    log = tmp_path / "dpkg.log"
    log.write_text("2026-12-09 10:00:00 upgrade bash:amd64 5.2 5.3\n2026-12-09 10:00:01 status installed bash:amd64 5.3\n"
                   "2026-01-01 10:00:00 install old:amd64 <none> 1\n")
    assert cs.dpkg_activity(t - 60, t + 60, (str(log),)) == [(t, "upgrade", "bash")]
    il = tmp_path / "installer.log"
    il.write_text("2026-12-09T10:00:00Z installed CyberShield DFIR by mint\n")
    assert cs.installer_activity(cs._utc_epoch("2026-12-09T10:00:00Z") - 5, cs._utc_epoch("2026-12-09T10:00:00Z") + 5, str(il))


# ---------------------------------------------------------------- decoys

def test_decoys_status_and_text(tmp_path):
    good, changed = tmp_path / "credentials", tmp_path / ".ssh" / "id_ed25519_backup"
    changed.parent.mkdir()
    good.write_text("[default]\naws_access_key_id = AKIAXXXX\n")
    changed.write_text("key")
    lst = tmp_path / "honeytokens.list"
    lst.write_text(f"{cs.sha256_file(str(good))}  {good}\n{'0' * 64}  {changed}\n{'1' * 64}  {tmp_path / 'gone'}\n")
    cfg = _cfg(tmp_path)
    with open(tmp_path / "cybershield-alerts.jsonl", "w") as f:
        f.write(json.dumps({"id": "cs-lin-024", "timestamp": "2026-12-09T10:00:00Z", "entry_digest": "e",
                            "evidence": f'type=PATH name="{good}"'}) + "\n")
    rows = cs.decoys_status(cfg, str(lst), runner=lambda cmd: f"-w {good} -p r -k cs_honeytoken\n")
    by = {r["path"]: r for r in rows}                         # default: nothing opened, size and date only
    assert by[str(good)]["state"].startswith("unchanged since planted") and by[str(good)]["watched"] and by[str(good)]["reads"] == 1
    later = os.stat(lst).st_mtime + 3600
    os.utime(changed, (later, later))
    assert {r["path"]: r for r in cs.decoys_status(cfg, str(lst), runner=lambda c: "")}[str(changed)]["state"] == "changed"
    chk = tmp_path / "check.json"
    rows = cs.decoys_status(cfg, str(lst), runner=lambda cmd: f"-w {good} -p r -k cs_honeytoken\n", deep=True,
                            selfcheck_path=str(chk))
    by = {r["path"]: r for r in rows}
    assert by[str(good)]["state"] == "intact" and not chk.exists()           # the self-check window is closed afterwards
    assert by[str(changed)]["state"] == "changed" and by[str(changed)]["kind"] == "SSH private key"
    assert by[str(tmp_path / "gone")]["state"] == "missing" and not by[str(tmp_path / "gone")]["watched"]
    text = cs.decoys_text(rows)
    assert "read 1 time(s), last 2026-12-09T10:00:00Z" in text and "NOT WATCHED" in text and "T1552.004" in text
    assert "No decoys planted" in cs.decoys_text([])


def test_installer_plants_an_ssh_decoy_without_pub():
    src = open(os.path.join(os.path.dirname(__file__), "..", "linux", "install-linux.sh"), encoding="utf-8").read()
    assert 'plant_decoy "$USER_HOME/.ssh/id_ed25519_backup" "$SUDO_USER" ssh' in src and 'rm -f "$path.pub"' in src


# ---------------------------------------------------------------- vault: where a break is, daily seals

def _vault(tmp_path, n=5):
    cfg = {"vault_log": str(tmp_path / "v" / "audit.log"), "evidence_dir": str(tmp_path / "ev")}
    os.makedirs(tmp_path / "ev")
    for i in range(n):
        cs.append_tamper_evident_log(cfg, 0.0, "INFO", "-", f"entry {i}", queue=False)
    return cfg


def test_break_says_between_which_entries(tmp_path):
    cfg = _vault(tmp_path)
    p = cfg["vault_log"]
    lines = open(p).read().splitlines()
    del lines[2]
    open(p, "w").write("\n".join(lines) + "\n")
    code, msg = cs.check_vault(cfg)
    assert code == 2 and "Broken chain at line 3: after the entry of" in msg and "and before the one of" in msg


def test_seal_written_to_every_copy_and_verified(tmp_path):
    cfg = _vault(tmp_path)
    seal = cs.write_seal(cfg)
    assert seal["count"] == 5 and len(seal["fingerprint"]) == 16
    copies = cs.seal_paths(cfg)
    assert len(copies) == 2 and all(os.path.exists(c) for c in copies)
    cs.write_seal(cfg)                                            # same count: not written twice
    assert all(len(open(c).read().splitlines()) == 1 for c in copies)
    code, msg = cs.check_vault(cfg)
    assert code == 0 and "1 daily seal(s) match" in msg
    cs.append_tamper_evident_log(cfg, 0.0, "INFO", "-", "after the seal", queue=False)
    assert cs.check_vault(cfg)[0] == 0


def test_rebuilt_chain_is_caught_by_a_seal_kept_elsewhere(tmp_path):
    cfg = _vault(tmp_path)
    cs.write_seal(cfg)
    os.remove(cs.seal_paths(cfg)[0])                              # the intruder deletes the local seal...
    p = cfg["vault_log"]
    lines = open(p).read().splitlines()
    os.remove(p)
    os.remove(p + ".head")
    for l in lines[:2]:                                           # ...and rebuilds a shorter, valid-looking chain
        cs.append_tamper_evident_log(cfg, 0.0, "INFO", "-", l.split("] ", 5)[-1].split(" | PREV_HASH")[0], queue=False)
    for i in range(3):
        cs.append_tamper_evident_log(cfg, 0.0, "INFO", "-", f"forged {i}", queue=False)
    code, msg = cs.check_vault(cfg)
    assert code == 2 and "seal of" in msg and "removed or rewritten" in msg


def test_empty_vault_is_not_sealed(tmp_path):
    assert cs.write_seal({"vault_log": str(tmp_path / "audit.log")}) is None


# ---------------------------------------------------------------- risk centre

DATA = cs.load_controls()
NOW = cs._utc_epoch("2026-12-09T12:00:00Z")


def test_new_scenario_and_control_fields_are_validated():
    refs, rules = cs.load_references(), [r["id"] for r in cs.load_sigma_rules("linux")]
    assert cs.control_problems(DATA, refs, rules) == []
    bad = json.loads(json.dumps(DATA))
    del bad["scenarios"][0]["physical"]
    bad["scenarios"][1]["treatments"].pop("avoid")
    bad["controls"][0]["type"] = "magic"
    text = " | ".join(cs.control_problems(bad, refs, rules))
    assert "missing physical" in text and "treatments must explain" in text and "type must be one of" in text


def test_treatment_decisions(tmp_path):
    path = str(tmp_path / "p.json")
    cs.save_risk_profile({"CTL-MFA": "yes"}, path)
    assert not cs.set_treatment("RSK-NOPE", "mitigate", "mint", "a long enough reason", path=path)[0]
    assert not cs.set_treatment("RSK-ACCOUNT", "ignore", "mint", "a long enough reason", path=path)[0]
    assert "owner" in cs.set_treatment("RSK-ACCOUNT", "mitigate", "", "a long enough reason", path=path)[1]
    assert "15 characters" in cs.set_treatment("RSK-ACCOUNT", "mitigate", "mint", "short", path=path)[1]
    assert "YYYY-MM-DD" in cs.set_treatment("RSK-ACCOUNT", "mitigate", "mint", "a long enough reason", "31/12", path=path)[1]
    assert not cs.set_treatment("RSK-THEFT", "accept", "mint", "desktop never leaves home", review_days=400, path=path)[0]
    ok, msg = cs.set_treatment("RSK-THEFT", "accept", "mint", "desktop never leaves home", review_days=30, path=path, now=NOW)
    assert ok and "review by 2027-01-08" in msg
    ok, _ = cs.set_treatment("RSK-THEFT", "mitigate", "mint", "encrypt the disk next time", "2026-12-01", path=path, now=NOW)
    prof = cs.load_risk_profile(path)
    assert prof["answers"] == {"CTL-MFA": "yes"}                       # the declared answers are kept
    assert prof["treatments"]["RSK-THEFT"]["option"] == "mitigate"
    assert prof["treatment_history"][0]["option"] == "accept"           # the old decision is kept, not lost
    assert "due on 2026-12-01" in cs.treatment_status(prof["treatments"]["RSK-THEFT"], NOW)
    assert "expired" in cs.treatment_status({"option": "accept", "review_by": "2026-01-01"}, NOW)
    assert cs.treatment_status({"option": "transfer"}, NOW) == ""
    assert cs.set_appetite("low", path)[0] and cs.appetite(cs.load_risk_profile(path)) == "Low"
    assert not cs.set_appetite("zero", path)[0]
    assert cs.within_appetite(9, "Medium") and not cs.within_appetite(10, "Medium")


def test_control_tests_are_chained_and_due(tmp_path):
    path = str(tmp_path / "tests.jsonl")
    res = [(c, "PASS", f"evidence {c['id']}") for c in DATA["controls"]]
    cs.record_control_tests(res, path, now=NOW - 40 * 86400)
    cs.record_control_tests([(c, "FAIL" if c["id"] == "CTL-BACKUP" else s, e) for c, s, e in res], path, now=NOW)
    hist, intact = cs.control_history(path)
    assert intact and len(hist["CTL-BACKUP"]) == 2
    upd = next(c for c in DATA["controls"] if c["id"] == "CTL-UPDATES")
    assert cs.control_next_test(upd, hist, NOW + 31 * 86400)[2] is True     # every 30 days
    assert cs.control_next_test(upd, {}, NOW)[0] is None
    qa = dict(cs.control_qa(next(c for c in DATA["controls"] if c["id"] == "CTL-BACKUP"), "FAIL", "no schedule", DATA, hist, NOW))
    assert "PASS -> FAIL" in qa["Does it actually work?"] and "Recovery" in qa["Is it preventive, detective, corrective or recovery?"]
    assert "RSK-DATALOSS: still covered by CTL-OFFLINE, CTL-RESTORE" in qa["What happens if it fails silently?"]
    lines = open(path).read().splitlines()
    lines[3] = lines[3].replace("PASS", "FAIL")                          # an edited record breaks the chain
    open(path, "w").write("\n".join(lines) + "\n")
    assert cs.control_history(path)[1] is False


def test_scenario_questions_answered_from_data(tmp_path):
    res = [(c, "PASS" if c["id"] == "CTL-MFA" else "FAIL", "x") for c in DATA["controls"]]
    rows = cs.risk_register(res, {"cs-lin-024": (2, 1)}, DATA)
    sc, r = next((sc, r) for sc, r in rows if sc["id"] == "RSK-ACCOUNT")
    prof = {"appetite": "Low", "treatments": {"RSK-ACCOUNT": {"option": "mitigate", "owner": "mint", "decided": "2026-12-09",
                                                              "reason": "two-factor everywhere", "due": "2027-01-31"}}}
    qa = dict(cs.scenario_qa(sc, r, res, prof, [{"id": "cs-lin-024", "timestamp": "2026-12-09T10:00:00Z",
                                                "title": "Decoy read", "entry_digest": "ab" * 32}], DATA))
    assert "+1 because 2 queued alert(s)" in qa["Why this likelihood?"] and "+1 because 1 was confirmed" in qa["Why this likelihood?"]
    assert "CTL-MFA PASS -" in qa["Why this likelihood?"]
    assert "Your appetite is Low" in qa["Is it within appetite?"]
    assert "Mitigate, owner mint" in qa["Who owns it, and when is it reviewed?"]
    assert "cs-lin-024" in qa["Which alerts touched it?"] and "--lesson abababababab" in qa["Which alerts touched it?"]
    for k in ("What is the asset, the threat and the vulnerability?", "What is the physical side of this risk?"):
        assert len(qa[k]) > 40


def test_overview_heat_map_and_kris(tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "risk_history_path", lambda user=None: str(tmp_path / "h.jsonl"))
    cfg = _cfg(tmp_path)
    res = [(c, "FAIL", "x") for c in DATA["controls"]]
    rows = cs.risk_register(res, {}, DATA)
    assert cs.record_risk_history(res, rows, now=NOW) and not cs.record_risk_history(res, rows, now=NOW + 60)
    text = cs.risk_overview_text(cfg, res, rows, {"appetite": "Medium"}, NOW)
    assert "RISK CENTRE" in text and "KEY RISK INDICATORS" in text and "TREATMENT PLAN" in text and "ABOVE APPETITE" in text
    heat = cs.heatmap_text(rows)
    assert heat.count("|") >= 30 and "RA=Ransomware" in heat and " ra RA" in heat.replace("  ", " ")
    kris = {n: (v, s) for n, v, s, _ in cs.risk_kris(cfg, res, rows, {}, NOW, history=({}, True))}
    assert kris["Control tests due"][1] == "WARN" and kris["Risks above appetite"][1] == "WARN"
    detail = cs.risk_detail_text("rsk-theft", cfg, res, rows, {})
    assert detail.startswith("RSK-THEFT") and "Why this impact?" in detail
    assert "No scenario" in cs.risk_detail_text("RSK-X", cfg, res, rows, {})


def test_learn_bridge_names_the_risk():
    blocks = cs.learn_blocks({"id": "cs-lin-037", "details": "x"}, "EU")
    text = "\n".join(b[1] for b in blocks)
    assert "WHICH RISK DOES THIS ALERT TOUCH?" in text and any(b[0] == "step" and b[2] == "cybershield --risks RSK-RANSOMWARE"
                                                                for b in blocks)


def test_installer_shows_the_engine_version():
    src = open(os.path.join(os.path.dirname(__file__), "..", "linux", "install-linux.sh"), encoding="utf-8").read()
    assert not re.search(r"DFIR v\d", src)                       # was stuck at "v4.27" for several releases
    out = os.popen("bash -c 'ENGINE_SRC=linux/cybershield_linux.py; " + re.search(r"^CS_VERSION=.*$", src, re.M).group(0)
                   .replace("'", "'\\''") + "; echo $CS_VERSION'").read().strip()
    assert out == cs.__version__



def test_decoy_reads_by_scanners_and_self_check_are_explained(tmp_path):
    line = ('type=SYSCALL msg=audit(1796730525.248:26): arch=c000003e syscall=257 success=yes exit=3 ppid=1 pid={pid} auid=4294967295 '
            'uid=0 comm="{comm}" exe="{exe}" key="cs_honeytoken"')
    a = {"id": "cs-lin-024"}
    for exe, eid in (("/usr/bin/aide", "EXP-DECOY-SCANNER"), ("/var/ossec/bin/wazuh-syscheckd", "EXP-DECOY-SCANNER"),
                     ("/usr/sbin/auditctl", "EXP-DECOY-RULELOAD")):
        e, _ = cs.explain_detection({}, a, line.format(pid=7, comm="x", exe=exe), package=0, maintenance=False)
        assert e["id"] == eid, exe
    cat = line.format(pid=7, comm="cat", exe="/usr/bin/cat")
    assert cs.explain_detection({}, a, cat, package=300, maintenance=False) == (None, None)
    sha = line.format(pid=7, comm="sha256sum", exe="/usr/bin/sha256sum")
    assert cs.explain_detection({}, a, sha, package=60, maintenance=False)[0]["id"] == "EXP-DECOY-INSTALLER"
    assert cs.explain_detection({}, a, sha, package=0, maintenance=False) == (None, None)
    chk = tmp_path / "c.json"
    chk.write_text(json.dumps({"pid": 4242, "until": time.time() + 60, "by": "mint"}))
    mine = line.format(pid=4242, comm="python3", exe="/usr/bin/python3.12")
    other = line.format(pid=4243, comm="python3", exe="/usr/bin/python3.12")
    orig = cs.SELFCHECK_FILE
    try:
        cs.SELFCHECK_FILE = str(chk)
        assert cs.explain_detection({}, a, mine, package=0, maintenance=False)[0]["id"] == "EXP-DECOY-SELF"
        assert cs.explain_detection({}, a, other, package=0, maintenance=False) == (None, None)
        chk.write_text(json.dumps({"pid": 4242, "until": time.time() - 1}))
        assert cs.explain_detection({}, a, mine, package=0, maintenance=False) == (None, None)
    finally:
        cs.SELFCHECK_FILE = orig
    aide, wazuh = cs.decoy_scanner_config(["/root/.ssh/id_ed25519_backup"])
    assert aide == "!/root/\\.ssh/id_ed25519_backup$" and "<ignore>/root/.ssh/id_ed25519_backup</ignore>" in wazuh
