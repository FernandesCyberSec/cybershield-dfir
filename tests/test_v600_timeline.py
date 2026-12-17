"""v6.0: one timeline on one UTC clock from the vault, auditd, the journal and the self-check, exportable to Timesketch's
CSV format (NIST SP 800-86 §3.3)."""
import csv
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

NOW = 1797526800.0                     # 2026-12-17T17:00:00Z


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def vault(tmp_path):
    cfg = {"vault_log": str(tmp_path / "vault" / "audit.log")}
    os.makedirs(tmp_path / "vault")
    with open(cfg["vault_log"], "w") as f:
        f.write(f"[{iso(NOW - 3 * 86400)}] [HOST:oem] [CVSS:7.5] [HIGH] [T1070.002] too old | PREV_HASH:{'0' * 64}\n")
        f.write(f"[{iso(NOW - 3600)}] [HOST:oem] [CVSS:7.5] [HIGH] [T1070.002] Log file deleted [EVIDENCE:sha256:{'a' * 64}]"
                f" | PREV_HASH:{'1' * 64}\n")
        f.write(f"[{iso(NOW - 600)}] [HOST:oem] [CVSS:0.0] [SEALED] [-] Acquisition sealed: CASE-memory-1 SHA256:{'b' * 64}"
                f" | PREV_HASH:{'2' * 64}\n")
    return cfg


def runner(cmd):
    if cmd[0] == "ausearch":
        lt = time.localtime(NOW - 1800)
        stamp = time.strftime("%m/%d/%Y %H:%M:%S", lt)
        rec = (f"type=SYSCALL msg=audit({stamp}.120:901) : arch=x86_64 syscall=execve success=yes auid=mint uid=root\n"
               f"type=PROCTITLE msg=audit({stamp}.120:901) : proctitle=rm -f /var/log/auth.log\n")
        return rec * 3                                   # the same event in three records: one row
    if cmd[0] == "journalctl":
        assert cmd[5] == f"@{int(NOW - 24 * 3600)}" and "_COMM=sudo" in cmd
        lines = [{"__REALTIME_TIMESTAMP": str(int((NOW - 1900) * 1e6)), "_COMM": "sudo",
                  "MESSAGE": "mint : TTY=pts/0 ; PWD=/home/mint ; USER=root ; COMMAND=/usr/bin/rm -f /var/log/auth.log"},
                 {"__REALTIME_TIMESTAMP": str(int((NOW - 1950) * 1e6)), "_COMM": "sudo",
                  "MESSAGE": "pam_unix(sudo:session): something uninteresting"}]
        return "\n".join(json.dumps(x) for x in lines)
    return ""


def test_sources_on_one_clock_in_order(tmp_path):
    cfg = vault(tmp_path)
    health = tmp_path / "health.log"
    health.write_text(f"{iso(NOW - 1700)} oem cybershield-health: LAYER_FAIL check=\"Black box\" detail=\"cut from 9 to 0 bytes\"\n")
    rows, notes = cs.unified_timeline(cfg, 24, now=NOW, runner=runner, health_path=str(health))
    got = [(r["source"], r["kind"]) for r in rows]
    assert got == [("vault", "alert"), ("journal", "privilege"), ("auditd", "exec"), ("health", "self-check"),
                   ("vault", "evidence")]
    assert rows[2]["user"] == "mint" and rows[2]["text"] == "rm -f /var/log/auth.log" and rows[2]["count"] == 1
    assert "EVIDENCE" not in rows[0]["text"] and "(T1070.002)" in rows[0]["text"] and rows[1]["user"] == "mint"
    text = cs.timeline_text(rows, notes, 24)
    assert "too old" not in text and "[mint] rm -f /var/log/auth.log" in text and "Z  vault   alert HIGH" in text


def test_repeats_collapse_and_the_csv_opens_in_timesketch(tmp_path):
    cfg = vault(tmp_path)

    def loop(cmd):
        if cmd[0] != "ausearch":
            return ""
        out = ""
        for i in range(5):
            stamp = time.strftime("%m/%d/%Y %H:%M:%S", time.localtime(NOW - 100 + i))
            out += f"type=PROCTITLE msg=audit({stamp}.0:{700 + i}) : proctitle=cut -d: -f1\n"
        return out
    rows, _ = cs.unified_timeline(cfg, 24, now=NOW, runner=loop, health_path=str(tmp_path / "none"))
    cut = [r for r in rows if r["source"] == "auditd"]
    assert len(cut) == 1 and cut[0]["count"] == 5
    p = tmp_path / "t.csv"
    assert cs.write_timeline_csv(rows, str(p)) == len(rows)
    rec = list(csv.DictReader(open(p)))
    assert {"message", "datetime", "timestamp_desc"} <= set(rec[0]) and rec[0]["datetime"].endswith("Z")
    assert oct(os.stat(p).st_mode & 0o777) == "0o600"


def test_without_root_it_says_what_is_missing(tmp_path):
    rows, notes = cs.unified_timeline({"vault_log": str(tmp_path / "absent" / "a.log")}, 24, now=NOW,
                                      runner=lambda c: "", health_path=str(tmp_path / "none"))
    assert rows == [] and any("sudo" in n for n in notes)
    assert "(nothing in this period)" in cs.timeline_text(rows, notes, 24)


def test_a_process_tree_is_one_row_and_typed_commands_stay(tmp_path):
    def tree(cmd):
        if cmd[0] != "ausearch":
            return ""
        out, n = "", 0
        for pid, ppid, c in (("100", "50", "bash install-linux.sh"), ("101", "100", "grep -c x"), ("102", "100", "systemctl daemon-reload"),
                             ("103", "102", "/usr/bin/systemd-tty-ask-password-agent --watch"), ("200", "60", "ls -la")):
            n += 1
            stamp = time.strftime("%m/%d/%Y %H:%M:%S", time.localtime(NOW - 500 + n))
            out += (f"type=SYSCALL msg=audit({stamp}.0:{900 + n}) : arch=x86_64 syscall=execve ppid={ppid} pid={pid} auid=mint uid=root\n"
                    f"type=PROCTITLE msg=audit({stamp}.0:{900 + n}) : proctitle={c}\n")
        return out
    rows, notes = cs.unified_timeline({"vault_log": str(tmp_path / "v.log")}, 24, now=NOW, runner=tree,
                                      health_path=str(tmp_path / "none"))
    text = cs.timeline_text(rows, notes, 24)
    assert "bash install-linux.sh   (+3 command(s) it started)" in text and "[mint] ls -la" in text
    assert "grep -c x" not in text and "2 row(s) from 5: commands started by others folded in" in text
    full = cs.timeline_text(rows, notes, 24, detail=True)
    assert "  └ [mint] grep -c x" in full and "(+3" not in full
    p = tmp_path / "t.csv"
    cs.write_timeline_csv(rows, str(p))
    rec = {r["message"]: r for r in csv.DictReader(open(p))}
    assert rec["/usr/bin/systemd-tty-ask-password-agent --watch"]["started_by"] == "bash install-linux.sh"


def test_journal_users_are_the_people_not_words():
    msgs = {"pam_unix(su:session): session opened for user root(uid=0) by mint(uid=1000)": "root",
            "Accepted publickey for mint from 192.0.2.4 port 2222 ssh2": "mint",
            "Failed password for invalid user admin from 198.51.100.7 port 22 ssh2": "admin",
            "New session c1 of user lightdm.": "lightdm",
            "pam_unix(sudo:session): session opened for user root(uid=0) by mint(uid=1000)": None}
    lines = "\n".join(json.dumps({"__REALTIME_TIMESTAMP": str(int((NOW - 60) * 1e6)), "_COMM": "x", "MESSAGE": m}) for m in msgs)
    rows, _ = cs.timeline_logins(NOW - 3600, runner=lambda c: lines)
    got = {r["text"][3:]: r["user"] for r in rows}
    assert got == {m: u for m, u in msgs.items() if u}


def test_file_integrity_and_suricata_join_the_clock(tmp_path):
    fim = tmp_path / "fim.log"
    fim.write_text(f"{iso(NOW - 900)}.000Z oem cybershield-fim: BASELINE files=12\n"
                   f"{time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(NOW - 800))}.123Z oem cybershield-fim: MODIFIED "
                   "category=cron path=/etc/cron.d/backdoor size=10->99 sha256=a->b\n")
    fast = tmp_path / "fast.log"
    lt = time.strftime("%m/%d/%Y-%H:%M:%S", time.localtime(NOW - 700))
    fast.write_text("".join(f"{lt}.123456  [**] [1:2001219:20] ET SCAN Potential SSH Scan [**] [Classification: Attempted "
                            f"Information Leak] [Priority: 2] {{TCP}} 185.220.101.42:{p} -> 192.168.1.10:22\n"
                            for p in (51234, 51235, 51236)))      # a new source port each time: still one row
    rows, _ = cs.unified_timeline({"vault_log": str(tmp_path / "v.log")}, 24, now=NOW, runner=lambda c: "",
                                  health_path=str(tmp_path / "none"), fim_path=str(fim), suricata_path=str(fast))
    assert [(r["source"], r["kind"], r["count"]) for r in rows] == [("fim", "file", 1), ("network", "suricata", 3)]
    assert rows[0]["text"] == "MODIFIED /etc/cron.d/backdoor (cron)"
    assert rows[1]["severity"] == "P2" and rows[1]["text"].endswith("185.220.101.42 -> 192.168.1.10:22")
    assert abs(rows[1]["t"] - (NOW - 700)) < 1                       # Suricata's local time read back as UTC


def test_a_big_log_is_read_from_its_end(tmp_path):
    p = tmp_path / "big.log"
    p.write_bytes(b"x" * 100 + b"\nlast line\n")
    assert cs._tail_lines(str(p), size=20) == ["last line"] and cs._tail_lines(str(tmp_path / "no")) == []


def test_repeats_are_stacked_in_the_text_but_kept_in_the_csv(tmp_path):
    rows = [{"t": NOW - 1000 + 140 * i, "source": "auditd", "kind": "exec", "severity": "", "user": "mint", "count": 1,
             "text": "/bin/sh -c /home/mint/.local/bin/limpar_share.sh"} for i in range(6)]
    rows.insert(3, {"t": NOW - 700, "source": "auditd", "kind": "exec", "severity": "", "user": "mint", "count": 1,
                    "text": "ls -la"})
    text = cs.timeline_text(rows, [], 24)
    assert text.count("limpar_share.sh") == 1 and "(×6 until " in text and "[mint] ls -la" in text
    assert "2 row(s) from 7" in text
    assert cs.timeline_text(rows, [], 24, detail=True).count("limpar_share.sh") == 6
    p = tmp_path / "t.csv"
    assert cs.write_timeline_csv(rows, str(p)) == 7


def test_ausearch_asks_for_the_exact_start_in_the_c_locale_and_says_when_it_times_out(monkeypatch):
    import subprocess
    seen = {}

    def run(cmd, **k):
        seen.update(cmd=cmd, env=k["env"], timeout=k["timeout"])
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    monkeypatch.setattr(cs.subprocess, "run", run)
    since = time.mktime((2026, 12, 17, 21, 5, 9, 0, 0, -1))
    out, note = cs.ausearch_since(["-k", "cs_exec"], since)
    assert seen["cmd"] == ["ausearch", "-k", "cs_exec", "-ts", "12/17/26", "21:05:09", "-i"]
    assert seen["env"]["LC_ALL"] == "C" and seen["timeout"] == cs.TIMELINE_AUSEARCH_TIMEOUT and note == ""

    def slow(cmd, **k):
        raise subprocess.TimeoutExpired(cmd, k["timeout"])
    monkeypatch.setattr(cs.subprocess, "run", slow)
    out, note = cs.ausearch_since(["-k", "cs_exec"], since)
    assert out == "" and "took longer than" in note and "--hours" in note


def test_two_digit_years_of_the_c_locale_are_read():
    stamp = time.strftime("%m/%d/%y %H:%M:%S", time.localtime(NOW - 60))
    out = (f"type=SYSCALL msg=audit({stamp}.012:5709) : arch=x86_64 syscall=execve ppid=10 pid=11 auid=mint uid=mint\n"
           f"type=PROCTITLE msg=audit({stamp}.012:5709) : proctitle=logger -t cs-lab connection from 203.0.113.66\n")
    rows, notes = cs.timeline_exec(NOW - 3600, runner=lambda c: out)
    assert len(rows) == 1 and abs(rows[0]["t"] - (NOW - 60)) < 1 and "203.0.113.66" in rows[0]["text"]
