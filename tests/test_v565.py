"""v5.6.5: the disks' own health (SMART / NVMe) watched every 6 hours (cs-lin-041), ransomware canary documents
(cs-lin-042), and detection health: what CyberShield can and cannot see on this computer."""
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
RULES = cs.load_sigma_rules("linux", [os.path.join(ROOT, "rules/sigma_rules.json")])


def smart_runner(nvme_errors=0, sata_pending=0, passed=True, critical=0, used=12):
    nvme = {"model_name": "Samsung SSD 980 PRO 1TB", "smart_status": {"passed": passed},
            "nvme_smart_health_information_log": {"critical_warning": critical, "available_spare": 100,
                                                  "available_spare_threshold": 10, "percentage_used": used,
                                                  "media_errors": nvme_errors}}
    sata = {"model_family": "WDC Blue", "smart_status": {"passed": True},
            "ata_smart_attributes": {"table": [{"id": 5, "raw": {"value": 0}}, {"id": 197, "raw": {"value": sata_pending}},
                                               {"id": 9, "raw": {"value": 12345}}]}}

    def run(cmd):
        if cmd == ["smartctl", "--scan"]:
            return "/dev/nvme0 -d nvme # /dev/nvme0, NVMe device\n/dev/sda -d sat # /dev/sda, ATA device\n"
        return json.dumps(nvme if cmd[-1] == "/dev/nvme0" else sata)
    return run


# ---- disk health ------------------------------------------------------------------------------------------------------
def test_readings_from_smartctl_json():
    disks = cs.disk_health_read(smart_runner(nvme_errors=3, sata_pending=2))
    nv, sa = disks
    assert nv["dev"] == "/dev/nvme0" and nv["counters"] == {"media errors": 3} and nv["used_pct"] == 12
    assert sa["model"] == "WDC Blue" and sa["counters"] == {"reallocated sectors": 0, "sectors waiting to be reallocated": 2}


def test_no_smartctl_or_asleep_gives_nothing():
    assert cs.disk_health_read(lambda cmd: "") == []
    assert cs.disk_health_read(lambda cmd: "/dev/sda -d sat\n" if cmd[1] == "--scan" else "Device is in STANDBY mode") == []


def test_a_healthy_disk_gives_no_problem_and_a_rise_is_reported_once():
    p, st = cs.disk_health_problems(cs.disk_health_read(smart_runner()))
    assert p == [] and st["/dev/nvme0"]["counters"] == {"media errors": 0}
    p, st = cs.disk_health_problems(cs.disk_health_read(smart_runner(nvme_errors=3)), st)
    assert [x["problem"] for x in p] == ["media errors rose from 0 to 3"] and p[0]["level"] == "warning"
    again, st = cs.disk_health_problems(cs.disk_health_read(smart_runner(nvme_errors=3)), st)
    assert again == []                                   # same value: said once, not every 6 hours
    more, _ = cs.disk_health_problems(cs.disk_health_read(smart_runner(nvme_errors=5)), st)
    assert more[0]["problem"] == "media errors rose from 3 to 5"


def test_failure_warning_and_wear():
    p, _ = cs.disk_health_problems(cs.disk_health_read(smart_runner(passed=False, critical=0x04, used=93)))
    probs = {x["problem"] for x in p if x["dev"] == "/dev/nvme0"}
    assert "the disk's own self-assessment says FAILED" in probs
    assert any(x.startswith("NVMe critical warning 0x04") for x in probs)
    assert "93% of the maker's rated endurance used" in probs
    assert {x["level"] for x in p if "FAILED" in x["problem"]} == {"critical"}


def test_a_counter_above_zero_the_first_time_is_reported():
    p, _ = cs.disk_health_problems(cs.disk_health_read(smart_runner(sata_pending=8)))
    assert [x["problem"] for x in p] == ["sectors waiting to be reallocated at 8"]


def test_the_line_raises_cs_lin_041(tmp_path):
    p, _ = cs.disk_health_problems(cs.disk_health_read(smart_runner(nvme_errors=1)))
    line = cs.disk_health_lines(p, host="oem")[0]
    assert 'device="/dev/nvme0"' in line and "level=warning" in line
    hits = cs.evaluate_sigma_alerts(line, RULES, cs.HEALTH_LOG)
    assert [h["id"] for h in hits] == ["cs-lin-041"]


def test_check_keeps_state_between_runs(tmp_path):
    state = str(tmp_path / "disk-health.json")
    assert cs.disk_health_check(smart_runner(nvme_errors=2), state)
    assert cs.disk_health_check(smart_runner(nvme_errors=2), state) == []
    assert json.load(open(state))["/dev/nvme0"]["counters"] == {"media errors": 2}


def test_health_monitor_reads_the_disks_every_six_hours(tmp_path):
    calls, t = [], {"b": 1000.0}
    mon = cs.HealthMonitor(str(tmp_path / "health.log"), ntp=lambda: "yes", wall=lambda: 1.0e9 + t["b"],
                           boot=lambda: t["b"], disks=lambda: [], smart=lambda: calls.append(1) or ["x DISK_HEALTH y"])
    mon.check()
    t["b"] += 3600
    mon.check()
    t["b"] += cs.DISK_HEALTH_SEC
    mon.check()
    assert len(calls) == 2 and open(tmp_path / "health.log").read().count("DISK_HEALTH") == 2

    def broken():
        raise OSError("no disk")
    cs.HealthMonitor(str(tmp_path / "h2.log"), ntp=lambda: "yes", disks=lambda: [], smart=broken).check()   # no crash


# ---- ransomware canaries ------------------------------------------------------------------------------------------
def test_canary_audit_record_raises_cs_lin_042():
    line = ('type=SYSCALL msg=audit(1765735200.123:9912): arch=c000003e syscall=82 success=yes exit=0 pid=4471 auid=1000 '
            'uid=1000 comm="enc" exe="/tmp/enc" key="cs_canary"')
    hits = cs.evaluate_sigma_alerts(line, RULES, "/var/log/audit/audit.log")
    assert [h["id"] for h in hits] == ["cs-lin-042"]
    rule = next(r for r in RULES if r["id"] == "cs-lin-042")
    assert rule["mitre"].startswith("T1486") and rule["tactic"].startswith("TA0040")


def test_canary_status_hashes_and_never_reads_the_credential_decoys(tmp_path):
    d = tmp_path / "00-Archive"
    d.mkdir()
    good, bad = d / "Accounts 2025.xlsx", d / "Tax return 2024.docx"
    good.write_text("canary")
    bad.write_text("canary")
    lst = tmp_path / "canaries.list"
    lst.write_text(f"{cs.sha256_file(str(good))}  {good}\n{cs.sha256_file(str(bad))}  {bad}\n{'0' * 64}  {d / 'gone.pdf'}\n")
    bad.write_text("encrypted!")
    rows = cs.decoys_status({"vault_log": str(tmp_path / "v.log")}, list_path=str(tmp_path / "none"),
                            runner=lambda cmd: f"-w {d} -p wa -k cs_canary\n", canary_path=str(lst))
    by = {os.path.basename(r["path"]): r for r in rows}
    assert by["Accounts 2025.xlsx"]["state"] == "intact" and by["Accounts 2025.xlsx"]["watched"]
    assert by["Tax return 2024.docx"]["state"] == "changed" and by["gone.pdf"]["state"] == "missing"
    text = cs.decoys_text(rows)
    assert "ransomware canary" in text and "never changed since it was planted" in text and "cs-lin-042" in text
    assert "<ignore>" not in text                         # canaries are not hidden from scanners (reads are harmless)
    assert cs.canary_dirs(str(lst)) == [str(d)]


def test_installer_plants_canaries_with_care():
    src = open(os.path.join(ROOT, "linux/install-linux.sh")).read()
    assert 'CANARY_DIR_NAME="00-Archive"' in src and "-w $d -p wa -k cs_canary" in src
    assert "--no-canaries) CANARY=\"n\"" in src and "xdg-user-dir DOCUMENTS" in src
    assert 'has a space in its path (auditd cannot watch it)' in src
    assert "already exists (not ours): left alone" in src     # never takes over a folder of the user's
    un = open(os.path.join(ROOT, "linux/uninstall-linux.sh")).read()
    assert "/etc/cybershield/canaries.list" in un


def _canary_script(tmp_path, body):
    src = open(os.path.join(ROOT, "linux/install-linux.sh")).read()
    fns = re.search(r"^CANARY_TEXT=.*?^plant_canaries\(\) \{.*?^\}\n", src, re.S | re.M).group(0)
    me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    # set -euo pipefail as in the installer: 5.6.5 piped 'yes' into head, and pipefail turned its SIGPIPE into a failure
    script = f'set -euo pipefail\nCANARY_LIST="{tmp_path}/c.list"\ntouch "$CANARY_LIST.new"\n{fns}\nME={me}\n{body}\n'
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)


def test_plant_canaries_runs_under_pipefail(tmp_path):
    """The installer's functions, run on their own: four documents, recorded with their SHA-256, folder only once."""
    (tmp_path / "home").mkdir()
    r = _canary_script(tmp_path, f'plant_canaries "{tmp_path}/home/00-Archive" $ME\n'
                                 f'plant_canaries "{tmp_path}/home/00-Archive" $ME\n'
                                 f'plant_canaries "{tmp_path}/missing/00-Archive" $ME\n')
    assert r.returncode == 0, r.stdout + r.stderr
    listed = open(f"{tmp_path}/c.list.new").read().splitlines()
    assert len(listed) == 4 and all(os.path.isfile(l.split("  ", 1)[1]) for l in listed)
    assert r.stdout.count("[OK] Canary documents planted") == 1 and "parent is missing" in r.stdout
    f = listed[0].split("  ", 1)[1]
    assert os.path.getsize(f) == 98304 and oct(os.stat(f).st_mode)[-3:] == "600"
    assert open(f).read(27) == "CyberShield canary document"


def test_what_the_565_bug_left_is_planted_again_and_a_users_folder_is_not(tmp_path):
    (tmp_path / "home/00-Archive").mkdir(parents=True)             # 5.6.5 left one partial document ...
    (tmp_path / "home/00-Archive/Accounts 2025.xlsx").write_text("CyberShield canary document: nobody")
    (tmp_path / "home/Documents/00-Archive").mkdir(parents=True)   # ... and an empty folder
    (tmp_path / "home/x/00-Archive").mkdir(parents=True)           # a folder of the user's, same name
    (tmp_path / "home/x/00-Archive/notes.txt").write_text("mine")
    r = _canary_script(tmp_path, f'plant_canaries "{tmp_path}/home/00-Archive" $ME\n'
                                 f'plant_canaries "{tmp_path}/home/Documents/00-Archive" $ME\n'
                                 f'plant_canaries "{tmp_path}/home/x/00-Archive" $ME\n')
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("[OK] Canary documents planted") == 2 and "x/00-Archive already exists (not ours)" in r.stdout
    assert len(open(f"{tmp_path}/c.list.new").read().splitlines()) == 8
    assert (tmp_path / "home/x/00-Archive/notes.txt").read_text() == "mine"


def test_doctor_checks_the_canaries(tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "canary_dirs", lambda path=None: [str(tmp_path / "gone")])
    monkeypatch.setattr(cs, "honeytokens", lambda path=None: [])
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    monkeypatch.setattr(cs, "shutil_which", lambda n: "/usr/sbin/" + n)
    res = cs.doctor({"vault_log": str(tmp_path / "v.log")}, runner=lambda cmd: "-k cs_canary\n")
    row = next(r for r in res if r[1] == "Ransomware canaries")
    assert row[0] == "WARN" and "missing" in row[2]


# ---- detection health ---------------------------------------------------------------------------------------------------
def test_detection_health_marks_missing_sources_and_empty_tactics():
    now = 2.0e9

    class St:
        def __init__(self, age):
            self.st_mtime = now - age

    def stat(p):
        if p.endswith("auth.log"):
            return St(60)
        if p.endswith("audit.log"):
            raise PermissionError(p)
        raise FileNotFoundError(p)
    h = cs.detection_health(RULES, now=now, stat=stat)
    src = {s["path"]: s for s in h["sources"]}
    assert src["/var/log/auth.log"]["state"] == "active" and src["/var/log/audit/audit.log"]["state"] == "unknown"
    assert src["/var/log/suricata/fast.log"]["state"] == "missing"
    assert h["components"]["Logon Session Creation"]["seen"] and not h["components"]["Network Traffic Content"]["seen"]
    assert h["tactics"]["TA0040"] and not h["tactics"]["TA0042"]
    text = cs.detection_health_text(h)
    for part in ("GAP  /var/log/suricata/fast.log", "TA0042 Resource Development: happens on the attacker's side",
                 "NOT SEEN Kernel Module Load", "never 'did not happen'", "blind spot:"):
        assert part in text, part


def test_every_rule_source_has_its_evidence_kinds():
    for r in RULES:
        if r.get("logsource"):
            assert r["logsource"] in cs.SOURCE_COMPONENTS, r["logsource"]


def test_detection_health_cli():
    assert cs.expand_subcommand(["detection", "health"]) == ["--detection-health"]
    r = subprocess.run([sys.executable, os.path.join(ROOT, "linux/cybershield_linux.py"), "detection", "health"],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0 and "DETECTION HEALTH" in r.stdout and "MITRE ATT&CK(R)" in r.stdout
