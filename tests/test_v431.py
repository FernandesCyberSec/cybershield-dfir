"""v4.31: disk-full warning (cs-lin-038), privacy scan and CTL-PRIVATEDATA, evidence on an encrypted volume (mount
guard, archive sealed in the vault), fairer backup assessment, quiet broken pipes, and the risk register."""
import json
import os
import subprocess
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

NOW = 1_796_830_000.0
DATA = cs.load_controls()
CTL = {c["id"]: c for c in DATA["controls"]}


def fs(pct, size_gib=100, frsize=4096):
    """A statvfs result where `pct` % is used and root's 5% reserve is not available to users."""
    blocks = size_gib * 2**30 // frsize
    used = int(blocks * pct / 100 * 0.95)
    reserved = int(blocks * 0.05)
    bfree = blocks - used
    return SimpleNamespace(f_blocks=blocks, f_bfree=bfree, f_bavail=max(0, bfree - reserved), f_frsize=frsize)


# ---------------------------------------------------------------- disk space

def test_disk_usage_matches_df_and_doctor_levels():
    pct, free, total = cs.disk_usage("/", statvfs=lambda p: fs(50))
    assert 49 <= round(pct) <= 51 and total == 100 * 2**30
    st = lambda p: SimpleNamespace(st_dev=1)                       # / and /var/log on the same filesystem  # noqa: E731
    assert cs.system_disk_check(statvfs=lambda p: fs(50), stat=st)[0] == "OK"
    assert cs.system_disk_check(statvfs=lambda p: fs(93), stat=st)[0] == "WARN"
    status, _, detail = cs.system_disk_check(statvfs=lambda p: fs(100), stat=st)
    assert status == "FAIL" and "cybershield --playbook cs-lin-038" in detail
    assert len(cs.disk_checks(statvfs=lambda p: fs(50), stat=st)) == 1     # one line per filesystem


def test_health_monitor_writes_each_crossing_once(tmp_path):
    level = {"pct": 50.0}
    mon = cs.HealthMonitor(str(tmp_path / "health.log"), ntp=lambda: "yes", wall=lambda: NOW, boot=lambda: 5000.0,
                           disks=lambda: [("/", level["pct"], 10 * 2**30)])
    seen = []

    def step(pct):
        level["pct"] = pct
        mon.last_ntp_check = None                    # run the periodic checks now
        seen.extend(l.split("cybershield-health: ")[1] for l in mon.check())
    for pct in (50, 91, 93, 98, 99, 95, 88, 80, 92):
        step(pct)
    assert [s.split()[0] for s in seen] == ["DISK_LOW", "DISK_CRITICAL", "DISK_OK", "DISK_LOW"]
    assert seen[0] == "DISK_LOW mount=/ used=91% free=10.0GiB"
    rules = cs.load_sigma_rules("linux")
    hits = [cs.evaluate_sigma_line(f"2026-12-09T16:05:00.000Z oem cybershield-health: {s}", rules, cs.HEALTH_LOG)
            for s in seen]
    assert [h["id"] if h else None for h in hits] == ["cs-lin-038", "cs-lin-038", None, "cs-lin-038"]


def test_disk_rule_scores_above_the_queue_threshold():
    rule = next(r for r in cs.load_sigma_rules("linux") if r["id"] == "cs-lin-038")
    assert float(rule["cvss"]) >= 6.5 and rule["logsource"] == cs.HEALTH_LOG
    assert cs.playbook_for("cs-lin-038")[0] == "disk-full"


# ---------------------------------------------------------------- privacy scan

def home_probe(tmp_path, mounts="", swaps="Filename Type Size Used Priority\n", user="mint"):
    root = tmp_path / "root"
    (root / "proc").mkdir(parents=True)
    (root / "proc/mounts").write_text(mounts)
    (root / "proc/swaps").write_text(swaps)
    pr = cs.HostProbe(str(root), lambda cmd: "", user=user, euid=1000, now=NOW)
    return pr, root


def put(root, rel, data=b"x" * 100, mtime=None):
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    if mtime:
        os.utime(p, (mtime, mtime))
    return p


def test_privacy_scan_finds_personal_data_and_leaks(tmp_path, monkeypatch):
    import pwd
    monkeypatch.setattr(pwd, "getpwnam", lambda u: SimpleNamespace(pw_dir="/home/mint"))
    mounts = ("/dev/nvme0n1p6 / ext4 rw 0 0\n/dev/mapper/veracrypt1 /media/veracrypt1 exfat rw 0 0\n")
    pr, root = home_probe(tmp_path, mounts, "Filename Type Size Used Priority\n/swapfile file 2097148 0 -2\n")
    put(root, "/home/mint/Desktop/IRS-2025.pdf")
    put(root, "/home/mint/Pictures/holiday.jpg")
    put(root, "/home/mint/.config/app/cache.png")                  # program data: not counted
    put(root, "/home/mint/VirtualBox VMs/Kali/Kali.vdi")
    put(root, "/home/mint/.local/share/Trash/files/old.odt")
    put(root, "/home/mint/.cache/thumbnails/large/a.png")
    put(root, "/home/mint/Downloads/setup.deb", mtime=NOW - 60 * 86400)
    put(root, "/home/mint/.local/share/recently-used.xbel", b'<bookmark href="a"/><bookmark href="b"/>')
    put(root, "/home/mint/.config/opensnitch/settings.conf",
        b"[database]\nfile=/home/mint/Desktop/OpenSnitch_logs/db\ntype=1\n\n[global]\n")
    os.symlink("/media/veracrypt1/Pessoal", root / "home/mint/Desktop/Pessoal")
    res = cs.privacy_scan(pr)
    assert res["encrypted_mounts"] == ["/media/veracrypt1"] and not res["home_encrypted"]
    assert set(res["personal"]) == {"Desktop", "Pictures"} and "VirtualBox VMs" in res["vm"]
    assert res["trash"][0] == 1 and res["thumbnails"][0] == 1 and res["recent"] == 2
    assert res["downloads_old"][0] == 1 and res["swap"] == ["/swapfile"]
    assert ("Desktop/Pessoal", "/media/veracrypt1/Pessoal") in res["protected_links"]
    assert any("OpenSnitch" in label for label, _ in res["app_history"])
    text = cs.privacy_text(res)
    for part in ("PROTECTED", "PERSONAL FILES OUTSIDE ENCRYPTION", "VIRTUAL MACHINE DISKS", "[!] Trash", "[!] Swap",
                 "gio trash --empty && sudo fstrim -v /", "read-only; nothing was changed"):
        assert part in text, part
    status, ev = cs._ctl_privatedata(pr, CTL["CTL-PRIVATEDATA"])
    assert status == "PARTIAL" and "Trash" in ev


def test_privatedata_pass_and_fail(tmp_path, monkeypatch):
    import pwd
    monkeypatch.setattr(pwd, "getpwnam", lambda u: SimpleNamespace(pw_dir="/home/mint"))
    pr, root = home_probe(tmp_path / "a", "/dev/mapper/veracrypt1 /media/veracrypt1 exfat rw 0 0\n")
    (root / "home/mint/Desktop").mkdir(parents=True)
    os.symlink("/media/veracrypt1/Pessoal", root / "home/mint/Desktop/Pessoal")
    assert cs._ctl_privatedata(pr, CTL["CTL-PRIVATEDATA"])[0] == "PASS"
    pr, root = home_probe(tmp_path / "b", "/dev/sda2 / ext4 rw 0 0\n")
    put(root, "/home/mint/Documents/contract.pdf")
    assert cs._ctl_privatedata(pr, CTL["CTL-PRIVATEDATA"])[0] == "FAIL"
    pr, root = home_probe(tmp_path / "c", "/dev/mapper/luks-1 /home ext4 rw 0 0\n")
    put(root, "/home/mint/Documents/contract.pdf")
    assert cs._ctl_privatedata(pr, CTL["CTL-PRIVATEDATA"]) == ("PASS", "the home folder is on an encrypted volume")


def test_encryption_fail_shows_the_compensating_control():
    results = [(CTL["CTL-ENCRYPTION"], "FAIL", "no encrypted layer"), (CTL["CTL-PRIVATEDATA"], "PASS", "linked")]
    assert "Compensating control" in cs.controls_text(results)
    results[1] = (CTL["CTL-PRIVATEDATA"], "FAIL", "none")
    assert "Compensating control" not in cs.controls_text(results)


# ---------------------------------------------------------------- evidence on an encrypted volume

def test_evidence_dir_guard():
    mounted = {"/media/veracrypt1"}
    ism = lambda p: p in mounted or p in ("/", "/run", "/media")          # noqa: E731
    assert cs.evidence_dir_problem("/home/mint/Desktop/evidence", ism) is None
    assert cs.evidence_dir_problem("/media/veracrypt1/Evidencias", ism) is None
    mounted.clear()
    problem = cs.evidence_dir_problem("/media/veracrypt1/Evidencias", ism)
    assert problem and "not mounted" in problem
    assert cs.evidence_dir_problem("/run/media/mint/USB/ev", ism)          # /run alone is not the volume


def test_reports_refused_when_the_volume_is_not_mounted(monkeypatch):
    monkeypatch.setattr(cs, "evidence_base", lambda cfg=None: "/media/veracrypt-not-mounted-xyz/Evidencias")
    with pytest.raises(RuntimeError, match="not mounted"):
        cs.execute_forensic_action("incident", {"id": "cs-lin-011"}, {"vault_log": "/nonexistent/v.log"})


def test_set_evidence_dir_writes_config_and_records(tmp_path, monkeypatch):
    rec = []
    monkeypatch.setattr(cs, "append_tamper_evident_log", lambda *a, **k: rec.append(a[4]))
    conf = tmp_path / "config.json"
    conf.write_text(json.dumps({"min_cvss": 6.5}))
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cs.set_evidence_dir({}, str(tmp_path), str(conf))[0] is False                  # needs root
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    ev = tmp_path / "ev"
    assert "does not exist" in cs.set_evidence_dir({}, str(ev), str(conf))[1]
    ev.mkdir()
    ok, msg = cs.set_evidence_dir({}, str(ev), str(conf))
    assert ok and json.loads(conf.read_text()) == {"min_cvss": 6.5, "evidence_dir": str(ev)}
    assert "Evidence folder changed" in rec[-1] and str(ev) in rec[-1]
    assert cs.set_evidence_dir({}, "default", str(conf))[0] and json.loads(conf.read_text())["evidence_dir"] == ""


def test_archive_evidence_compared_and_sealed(tmp_path, monkeypatch):
    rec = []
    monkeypatch.setattr(cs, "append_tamper_evident_log", lambda *a, **k: rec.append(a[4]))
    src = tmp_path / "evidencias"
    (src / "CASO-1").mkdir(parents=True)
    (src / "CASO-1" / "volatil_sessoes.txt").write_text("mint pts/1\n")
    (src / "nota.txt").write_text("x")
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cs.archive_evidence({}, str(src), str(tmp_path / "out"))[0] is False
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    ok, msg = cs.archive_evidence({}, str(src), str(tmp_path / "out"), now=NOW)
    assert ok, msg
    tar = tmp_path / "out" / "evidencias-20261209-152640Z.tar"
    side = (tmp_path / "out" / "evidencias-20261209-152640Z.tar.sha256").read_text()
    assert tar.exists() and side.split()[0] == cs.sha256_file(str(tar)) and "2 files" in msg
    assert rec[-1].startswith("Evidence archived: evidencias-20261209-152640Z.tar") and side.split()[0] in rec[-1]
    assert (src / "nota.txt").exists()                                  # the original is never touched
    fake = lambda cmd: SimpleNamespace(returncode=1 if "-df" in cmd else 0, stdout="nota.txt: Mod time differs", stderr="")  # noqa: E731
    ok, msg = cs.archive_evidence({}, str(src), str(tmp_path / "out2"), runner=fake, now=NOW)
    assert not ok and "[MISMATCH]" in msg
    assert "inside the folder" in cs.archive_evidence({}, str(src), str(src / "arch"))[1]


# ---------------------------------------------------------------- fairer backup assessment, broken pipe

def test_manual_backups_and_unreadable_timeshift(tmp_path):
    pr = cs.HostProbe(str(tmp_path), lambda cmd: "", euid=1000, now=NOW)
    assert cs._ctl_backup(pr, CTL["CTL-BACKUP"])[0] == "FAIL"
    pr.answers = {"CTL-BACKUP-MANUAL": "yes"}
    status, ev = cs._ctl_backup(pr, CTL["CTL-BACKUP"])
    assert status == "PARTIAL" and "by hand" in ev
    pr.answers = {}
    ts = tmp_path / "etc/timeshift/timeshift.json"
    ts.parent.mkdir(parents=True)
    ts.write_text("{}")
    os.chmod(ts, 0o000)
    if os.access(ts, os.R_OK):
        pytest.skip("running as root: the file stays readable")
    status, ev = cs._ctl_backup(pr, CTL["CTL-BACKUP"])
    assert status == "UNKNOWN" and "sudo" in ev


def test_broken_pipe_is_quiet():
    code = ("import sys; sys.argv=['cybershield','--glossary']; sys.path.insert(0, %r); "
            "from linux import cybershield_linux as cs; sys.exit(cs.run_cli(['--glossary']))") % os.path.join(os.path.dirname(__file__), "..")
    r = subprocess.run(f"{sys.executable} -c \"{code}\" | head -1", shell=True, capture_output=True, text=True)
    assert "BrokenPipeError" not in r.stderr and "Traceback" not in r.stderr and r.stdout.strip()


# ---------------------------------------------------------------- risk register

def test_risk_register_arithmetic_and_order():
    res = [(c, "FAIL", "") for c in DATA["controls"]]
    rows = cs.risk_register(res, {}, DATA)
    by = {sc["id"]: r for sc, r in rows}
    assert by["RSK-RANSOMWARE"]["inherent"] == 15 and by["RSK-RANSOMWARE"]["residual"] == 15
    assert [r["residual"] for _, r in rows] == sorted((r["residual"] for _, r in rows), reverse=True)
    good = [(c, "PASS", "") for c in DATA["controls"]]
    by = {sc["id"]: r for sc, r in cs.risk_register(good, {}, DATA)}
    assert by["RSK-RANSOMWARE"]["residual"] == 2 and cs.risk_level(2) == "Low"
    assert by["RSK-ACCOUNT"]["l1"] == 2 and by["RSK-DATALOSS"]["i1"] == 1
    seen = {sc["id"]: r for sc, r in cs.risk_register(good, {"cs-lin-037": (3, 1)}, DATA)}
    assert seen["RSK-RANSOMWARE"]["l0"] == 5 and seen["RSK-RANSOMWARE"]["seen"] == 3 and seen["RSK-RANSOMWARE"]["confirmed"] == 1
    text = cs.risk_text(cs.risk_register(res, {}, DATA), res)
    assert "RISK REGISTER" in text and "ISO/IEC 27005:2022" in text and "Treat:" in text
    assert [cs.risk_level(s) for s in (4, 5, 9, 10, 16, 20)] == ["Low", "Medium", "Medium", "High", "High", "Critical"]


def test_detections_exclude_false_positives(monkeypatch):
    # v5.0: counted from the triage queue (all_alerts), not from every detection in the SIEM export
    rows = [{"id": "cs-lin-037", "timestamp": "2026-12-01T10:00:00Z", "entry_digest": "a"},
            {"id": "cs-lin-037", "timestamp": "2026-12-02T10:00:00Z", "entry_digest": "b"},
            {"id": "cs-lin-003", "timestamp": "2026-12-03T10:00:00Z", "entry_digest": "c"}]
    monkeypatch.setattr(cs, "all_alerts", lambda cfg: [dict(r) for r in rows])
    monkeypatch.setattr(cs, "alert_states", lambda cfg: {"a": {"state": "closed", "verdict": "fp"},
                                                         "c": {"state": "closed", "verdict": "tp"}})
    now = cs._utc_epoch("2026-12-05T00:00:00Z")
    assert cs.detections_by_rule({}, now=now) == {"cs-lin-037": (1, 0), "cs-lin-003": (1, 1)}


def test_scenarios_validated():
    refs, rules = cs.load_references(), [r["id"] for r in cs.load_sigma_rules("linux")]
    assert cs.control_problems(DATA, refs, rules) == []
    bad = dict(DATA, scenarios=[dict(DATA["scenarios"][0], likelihood=7, rules=["cs-lin-999"],
                                     controls=[{"id": "CTL-NOPE", "on": "impact", "by": 1}])])
    problems = "\n".join(cs.control_problems(bad, refs, rules))
    assert "1-5" in problems and "cs-lin-999" in problems and "CTL-NOPE" in problems
