"""v4.26: file quarantine; lessons and cases explain from the evidence (no quizzes)."""
import json
import os
import stat
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402


def _setup(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    os.makedirs(tmp_path / "v")
    return {"vault_log": str(tmp_path / "v" / "a.log")}, str(tmp_path / "q")


def test_quarantine_and_restore(tmp_path, monkeypatch):
    cfg, qdir = _setup(tmp_path, monkeypatch)
    f = tmp_path / "home" / "Downloads" / "ImageGenPro.py"
    f.parent.mkdir(parents=True)
    f.write_text('#!/usr/bin/env python3\nHF = "hf_' + "a" * 34 + '"\nurl = "https://router.huggingface.co/v1"\n')
    os.chmod(f, 0o750)
    os.utime(f, (1796815000, 1796815000))
    digest = cs.sha256_file(str(f))
    assert "--reason" in cs.quarantine_file(cfg, str(f), "short", qdir)[1]
    ok, msg = cs.quarantine_file(cfg, str(f), "AI indicators in a download, case 7", qdir, now=1796815300)
    assert ok and not f.exists() and digest in msg and "AI indicators: key" in msg
    qid = msg.split("quarantine ")[1].split(" ")[0]
    assert cs.QID_RE.match(qid) and stat.S_IMODE(os.stat(qdir).st_mode) == 0o700
    meta = json.load(open(os.path.join(qdir, qid, "metadata.json")))
    assert meta["sha256"] == digest and meta["mode"] == "0750" and meta["ai_indicators"]["verdict"] == "key"
    assert stat.S_IMODE(os.stat(os.path.join(qdir, qid, "payload.gz")).st_mode) == 0o400
    vault = open(cfg["vault_log"]).read()
    assert f"Quarantined {qid}: {f} SHA256:{digest}" in vault
    listing = cs.quarantine_list(qdir)
    assert qid in listing and "in quarantine" in listing and "AI key" in listing
    assert cs.quarantine_check(qdir)[0] == ("OK" if os.getuid() == 0 else "FAIL")     # must be owned by root
    ok, msg = cs.restore_file(cfg, qid, "False positive: my own tool", qdir=qdir)
    assert ok and f.exists() and cs.sha256_file(str(f)) == digest
    st = os.stat(f)
    assert stat.S_IMODE(st.st_mode) == 0o750 and int(st.st_mtime) == 1796815000
    assert "already restored" in cs.restore_file(cfg, qid, "again and again", qdir=qdir)[1]
    assert f"Restored {qid} to {f}" in open(cfg["vault_log"]).read()


def test_quarantine_refusals(tmp_path, monkeypatch):
    cfg, qdir = _setup(tmp_path, monkeypatch)
    link = tmp_path / "link"
    link.symlink_to("/etc/hostname")
    assert "symbolic link" in cs.quarantine_file(cfg, str(link), "reason long enough", qdir)[1]
    assert "not a regular file" in cs.quarantine_file(cfg, str(tmp_path), "reason long enough", qdir)[1]
    for p in ("/usr/bin/sudo", "/etc/passwd", "/bin/ls", "/var/lib/cybershield-vault/x"):
        assert cs.QUARANTINE_PROTECTED.search(p), p
    assert not cs.QUARANTINE_PROTECTED.search("/etc/cron.d/sysupdate") and not cs.QUARANTINE_PROTECTED.search("/tmp/.x/updater")
    assert "part of the operating system" in cs.quarantine_file(cfg, "/etc/passwd", "reason long enough", qdir)[1]
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert "needs root" in cs.quarantine_file(cfg, "/tmp/x", "reason long enough", qdir)[1]
    assert "root only" in cs.quarantine_list(qdir)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert "Give the quarantine id" in cs.restore_file(cfg, "../../etc", "reason long enough", qdir=qdir)[1]


def test_restore_never_overwrites_and_detects_tampering(tmp_path, monkeypatch):
    cfg, qdir = _setup(tmp_path, monkeypatch)
    f = tmp_path / "evil.sh"
    f.write_text("echo hi\n")
    ok, msg = cs.quarantine_file(cfg, str(f), "suspicious script found", qdir)
    qid = msg.split("quarantine ")[1].split(" ")[0]
    f.write_text("new file in its place\n")
    assert "exists: restore elsewhere" in cs.restore_file(cfg, qid, "check the old one", qdir=qdir)[1]
    meta_p = os.path.join(qdir, qid, "metadata.json")
    os.chmod(meta_p, 0o600)
    meta = json.load(open(meta_p))
    meta["sha256"] = "0" * 64
    json.dump(meta, open(meta_p, "w"))
    assert "no longer matches" in cs.restore_file(cfg, qid, "check the old one", to=str(tmp_path / "o.sh"), qdir=qdir)[1]


def test_running_process_is_reported(tmp_path):
    proc = tmp_path / "proc"
    (proc / "4242").mkdir(parents=True)
    (proc / "4242" / "exe").symlink_to("/tmp/.x/updater")
    assert cs.processes_running("/tmp/.x/updater", str(proc)) == [4242]


def test_no_quizzes_anywhere():
    assert not any("quiz" in l for l in cs.load_academy()["lessons"].values())
    assert not any("questions" in c for c in cs.load_cases()["cases"])
    assert not hasattr(cs, "run_quiz")
    pb = cs.load_playbooks()["playbooks"]
    assert any("cybershield --quarantine" in s["cmd"] for s in pb["persistence-cron"]["steps"])


def test_aide_daily_rotation_is_not_alerted():
    """Seen on 2026-12-09 10:18: AIDE's daily check (run as _aide) rotating /var/log/aide/aide.log* with savelog."""
    from tests.test_v416 import _event, _run
    rules = cs.load_sigma_rules("linux")
    hx = "726D002D66"
    aide = (_event(2328, 263, "rm", "/usr/bin/rm", "/", [('"/var/log/aide//aide.log.6"', "UNKNOWN")], hx, parent="/var/log/aide//",
                   success="no", exit_="-2")
            + _event(2329, 263, "rm", "/usr/bin/rm", "/", [('"/var/log/aide//aide.log.6.gz"', "DELETE")], hx, parent="/var/log/aide//")
            + _event(2330, 263, "gzip", "/usr/bin/gzip", "/", [('"aide.log.0"', "DELETE")], hx, parent="/var/log/aide//")
            + _event(2331, 264, "mv", "/usr/bin/mv", "/", [('"/var/log/aide/aide.log.new"', "DELETE"),
                                                           ('"/var/log/aide/aide.log"', "DELETE"), ('"/var/log/aide/aide.log"', "CREATE")],
                     hx, parent="/var/log/aide/"))
    assert _run(aide, rules) == []
    other = _event(2340, 263, "rm", "/usr/bin/rm", "/", [('"/var/log/aide/aide.log.1"', "DELETE"), ('"/var/log/auth.log"', "DELETE")],
                   hx, parent="/var/log/")
    assert [a["id"] for a in _run(other, rules)] == ["cs-lin-019"]


def test_lesson_fields_match_any_service_or_pid():
    real = ("2026-12-09T11:19:45.734496+00:00 oem su: pam_unix(su-l:auth): authentication failure; logname=mint uid=1000 euid=0 "
            "tty=/dev/pts/2 ruser=mint rhost=  user=root")
    rows = {k: v for k, v, _ in cs.evidence_fields(cs.load_academy()["lessons"]["cs-lin-011"], real)}
    assert rows["pam_unix(sudo:auth)"] == "pam_unix(su-l:auth)" and rows["user=mint"] == "user=root"
    ssh = "2026-12-09T03:12:44+00:00 oem sshd[1234]: Failed password for root from 203.0.113.9 port 5 ssh2"
    rows = {k: v for k, v, _ in cs.evidence_fields(cs.load_academy()["lessons"]["cs-lin-003"], ssh)}
    assert rows["sshd[7781]"] == "sshd[1234]"
