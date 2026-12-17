"""v6.0: logs copied from another computer run through the same rules as the live service, without changing the copies
(hashed before and after, ISO/IEC 27037:2012 §6) and without queuing anything on this computer."""
import gzip
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

AUTH = [f"2026-12-03T11:45:{s:02d}.000001+00:00 web1 sshd[1234]: Failed password for root from 185.220.101.42 port 22 ssh2"
        for s in range(0, 12, 2)] + [
        "2026-12-03T16:01:30.000001+00:00 web1 useradd[4310]: new user: name=toor, UID=0, GID=0, home=/root, shell=/bin/bash"]
FAST = ["12/03/2026-15:00:00.123456  [**] [1:2001219:20] ET SCAN Potential SSH Scan [**] [Classification: Attempted "
        "Information Leak] [Priority: 2] {TCP} 185.220.101.42:51234 -> 192.168.1.10:22"]


def evidence(tmp_path):
    src = tmp_path / "web1" / "var" / "log"
    (src / "suricata").mkdir(parents=True)
    (src / "auth.log").write_text("\n".join(AUTH[:-1]) + "\n")
    with gzip.open(src / "auth.log.2.gz", "wt") as f:
        f.write(AUTH[-1] + "\n")
    (src / "suricata" / "fast.log").write_text("\n".join(FAST) + "\n")
    (src / "notes.txt").write_text("not a log\n")
    outside = tmp_path / "secret.log"
    outside.write_text("must never be read\n")
    os.symlink(outside, src / "syslog")                       # a link out of the evidence is never followed
    return tmp_path / "web1"


def test_another_computers_logs_through_the_same_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    src = evidence(tmp_path)
    cfg = {"vault_log": str(tmp_path / "vault" / "audit.log")}
    out = tmp_path / "results"
    out.mkdir()
    ok, lines = cs.import_logs(cfg, str(src), str(out))
    assert ok, lines
    res = out / os.listdir(out)[0]
    dets = [json.loads(x) for x in open(res / "detections.jsonl")]
    ids = [d["id"] for d in dets]
    assert ids.count("cs-lin-003") == 1                       # six failures in a minute: one alert, not six
    assert "cs-lin-006" in ids and "cs-lin-009" in ids
    assert [d["time"] for d in dets] == sorted(d["time"] for d in dets)          # one clock across the files
    manifest = open(res / "MANIFEST.sha256").read()
    assert "var/log/auth.log.2.gz" in manifest and "syslog" not in manifest and "notes.txt" not in manifest
    summary = open(res / "SUMMARY.txt").read()
    assert "Files unchanged by the analysis: yes" in summary
    scores = [float(x.split()[0]) for x in summary.splitlines() if " × cs-lin-" in x]
    assert len(scores) >= 3 and scores == sorted(scores, reverse=True)       # most severe first, not most frequent
    assert "Offline import IMPORT-" in open(cfg["vault_log"]).read() and cs.check_vault(cfg)[0] == 0
    assert not os.path.exists(cs.vault_paths(cfg)["alerts"])                  # nothing queued on this computer
    assert "message,datetime,timestamp_desc" in open(res / "timeline.csv").readline()


def test_nothing_to_import(tmp_path):
    ok, lines = cs.import_logs({}, str(tmp_path))
    assert not ok and "No known logs" in lines[0]
    ok, lines = cs.import_logs({}, str(tmp_path / "missing"))
    assert not ok and "not a folder" in lines[0]
