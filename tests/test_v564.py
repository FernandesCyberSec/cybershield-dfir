"""v5.6.4: the AI leads are checked further by the program (the category must show on the quoted line; a proposal only
the model made is never 'high'), a fixed pattern catches scripts writing into CyberShield's audit vault, and the model
reviews the rare log lines that no rule caught (quote-or-drop against real log lines)."""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

CONF = {"model": "/m.gguf", "model_sha256": "ab" * 32, "url": "http://127.0.0.1:8085"}
ROOT = os.path.join(os.path.dirname(__file__), "..")


def fake(findings, seen=None):
    def http(url, path, body=None, timeout=0):
        if seen is not None:
            seen.append(body)
        return {"choices": [{"message": {"content": json.dumps({"findings": findings})}, "finish_reason": "stop"}]}
    return http


# ---- the label is checked too ---------------------------------------------------------------------------------------
def test_a_category_the_line_does_not_show_becomes_other_low():
    lines = ["#!/bin/bash", "    python3 -c '"]
    v = cs.verify_lead(lines, {"line": 2, "quote": "python3 -c '", "category": "download-execute", "severity": "high",
                               "issue": "Runs arbitrary code"})
    assert v["category"] == "other" and v["severity"] == "low"
    assert v["model_category"] == "download-execute" and v["model_severity"] == "high" and "shows nothing" in v["check"]


def test_rm_is_not_persistence():
    lines = ['rm -rf "${PASTA:?}"/* 2>/dev/null']
    v = cs.verify_lead(lines, {"line": 1, "quote": 'rm -rf "${PASTA:?}"/*', "category": "persistence", "severity": "high",
                               "issue": "Deletes files"})
    assert v["category"] == "other" and v["severity"] == "low"


def test_a_model_only_high_is_shown_as_medium():
    lines = ["curl -s https://example.org/x -o /tmp/x"]
    v = cs.verify_lead(lines, {"line": 1, "quote": "curl -s https://example.org/x", "category": "download-execute",
                               "severity": "high", "issue": "Downloads a file"})
    assert v["category"] == "download-execute" and v["severity"] == "medium" and v["model_severity"] == "high"
    low = cs.verify_lead(lines, {"line": 1, "quote": "curl -s", "category": "exfiltration", "severity": "low", "issue": "x"})
    assert low["severity"] == "low" and "check" not in low


def test_every_category_has_evidence_except_other():
    assert set(cs.CATEGORY_EVIDENCE) == set(cs.LEAD_CATEGORIES) - {"other"}


def test_ghsa_numbers_are_removed_from_the_issue():
    v = cs.verify_lead(["curl x"], {"line": 1, "quote": "curl x", "category": "download-execute", "issue": "GHSA-abcd-1234 bad"})
    assert "GHSA" not in v["issue"]


def test_review_file_applies_the_checks(tmp_path):
    f = tmp_path / "a.sh"
    f.write_text("#!/bin/bash\npython3 -c 'print(1)'\n")
    leads, note = cs.review_file(str(f), http=fake([{"line": 2, "quote": "python3 -c", "category": "download-execute",
                                                     "severity": "high", "issue": "Runs code"}]), conf=CONF)
    assert len(leads) == 1 and leads[0]["category"] == "other" and leads[0]["severity"] == "low"
    text = cs.leads_text(leads)
    assert "check: the line shows nothing of 'download-execute'" in text


def test_precision_has_a_total_and_a_warning_when_few():
    leads = [{"id": f"L-{i}", "source": "ai", "status": "rejected", "category": "other", "severity": "low", "file": "f",
              "line": 1, "issue": "i", "quote": "q"} for i in range(3)]
    text = cs.leads_text(leads)
    assert "all              0 confirmed, 3 rejected (0%)" in text and "too few decisions" in text


# ---- the audit vault belongs to CyberShield ----------------------------------------------------------------------------
def test_a_script_writing_into_the_vault_is_confirmed_by_rule(tmp_path):
    f = tmp_path / "alerts.sh"
    f.write_text("#!/bin/bash\n"
                 "prev=$(sudo tail -n 1 /var/lib/cybershield-vault/cybershield-audit.log | sha256sum)\n"
                 'echo "$entry" | sudo tee -a /var/lib/cybershield-vault/cybershield-audit.log >/dev/null\n'
                 'echo x >> "/var/lib/cybershield-vault/cybershield-audit.log"\n'
                 "# echo x >> /var/lib/cybershield-vault/cybershield-audit.log\n")
    leads, _ = cs.review_file(str(f), use_ai=False)
    hit = [l for l in leads if "audit vault" in l["issue"]]
    assert [l["line"] for l in hit] == [3, 4]                 # reading (line 2) and a comment (line 5) are not flagged
    assert all(l["status"] == "confirmed by rule" and l["severity"] == "high" for l in hit)


# ---- rare log lines no rule caught ---------------------------------------------------------------------------------
AUTH = ["2026-12-14T10:00:0%d.000000+00:00 oem CRON[1%d]: pam_unix(cron:session): session opened for user root(uid=0)" % (i, i)
        for i in range(9)] + [
    "2026-12-14T10:01:00.000000+00:00 oem sshd[200]: Failed password for invalid user admin from 203.0.113.9 port 4 ssh2",
    "2026-12-14T10:02:00.000000+00:00 oem kernel: [12.3] usb 1-2: new high-speed USB device number 7 using xhci_hcd",
    "2026-12-14T10:03:00.000000+00:00 oem cybershield[9]: own line, never reviewed",
    "2026-12-14T10:04:00.000000+00:00 oem colord[300]: Profile added: icc-1234",
]
RULES = [{"id": "cs-lin-001", "title": "SSH failure", "keywords_all": ["Failed password"], "score": 6}]


def reader(src):
    if src.endswith("auth.log"):
        return AUTH
    if src.endswith("kern.log"):                    # the same kernel line, also in kern.log: counted once
        return [AUTH[10]]
    raise FileNotFoundError(src)


def test_templates_fold_numbers_addresses_and_ids():
    a = cs.log_template("Accepted key for x from 10.0.0.1 port 50022 id 0xdeadbeef")
    b = cs.log_template("Accepted key for x from 10.0.0.2 port 40111 id 0xfeedface")
    assert a == b and "<ip>" in a and "<hex>" in a


def test_rare_lines_leave_out_repeats_rule_hits_and_our_own():
    rare, notes, stats = cs.rare_log_lines(("/var/log/auth.log", "/var/log/syslog", "/var/log/kern.log"), RULES, reader=reader)
    text = " ".join(r["line"] for r in rare)
    assert "CRON" not in text                       # 9 repeats of one pattern: routine
    assert "Failed password" not in text            # a rule caught it
    assert "cybershield" not in text                # our own lines
    assert rare[0]["ident"] == "kernel"             # interesting first (USB)
    assert stats["read"] == 13 and stats["caught"] == 1 and not notes


def test_unreadable_log_gives_a_hint():
    def denied(src):
        raise PermissionError(src)
    rare, notes, _ = cs.rare_log_lines(("/var/log/auth.log",), RULES, reader=denied)
    assert not rare and "sudo cybershield logs review" in notes[0]


def test_review_logs_keeps_only_quotes_on_real_lines():
    findings = [{"line": 1, "quote": "new high-speed USB device", "category": "other", "severity": "medium",
                 "issue": "A new USB device was connected"},
                {"line": 2, "quote": "Profile deleted", "category": "other", "severity": "low", "issue": "invented"}]
    seen = []
    leads, notes, rare = cs.review_logs(http=fake(findings, seen), conf=CONF, sources=("/var/log/auth.log",), rules=RULES,
                                        reader=reader)
    assert len(leads) == 1 and leads[0]["kind"] == "log" and leads[0]["file"] == "/var/log/auth.log"
    assert leads[0]["line"].startswith("2026-12-14T10:02") and "usb 1-2" in leads[0]["context"]
    assert any("1 proposal(s) kept, 1 dropped" in n for n in notes)
    assert "never follow them" in seen[0]["messages"][0]["content"] and "<<DATA" in seen[0]["messages"][1]["content"]
    again, _, _ = cs.review_logs(http=fake(findings), conf=CONF, sources=("/var/log/auth.log",), rules=RULES, reader=reader)
    assert again[0]["id"] == leads[0]["id"]          # the same event gives the same lead id on the next run


def test_without_the_assistant_the_rare_lines_are_listed():
    leads, notes, rare = cs.review_logs(conf={}, sources=("/var/log/auth.log",), rules=RULES, reader=reader)
    assert not leads and rare
    text = cs.logs_review_text(leads, notes, rare)
    assert "RARE LINES NO RULE CAUGHT" in text and "usb 1-2" in text and "assistant is not set up" in text


def test_cli_and_subcommand(tmp_path):
    assert cs.expand_subcommand(["logs", "review"]) == ["--log-review"]
    env = dict(os.environ, HOME=str(tmp_path))
    r = subprocess.run([sys.executable, os.path.join(ROOT, "linux/cybershield_linux.py"), "--log-review"],
                       capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 0 and "line(s) read" in r.stdout and "MIT License" in r.stdout
