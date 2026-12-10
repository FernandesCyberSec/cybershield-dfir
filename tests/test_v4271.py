"""v4.27.1: the console's Learn tab answers what happened, what it is, why it happened, why it matters and what to do,
step by step, each command with its reason, from the alert's own log line."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

SU = ("Dec  9 11:19:45 oem su: pam_unix(su-l:auth): authentication failure; logname=mint uid=1000 euid=0 tty=/dev/pts/1 "
      "ruser=mint rhost=  user=root")


def texts(blocks):
    return "\n".join(b[1] + ("\n" + b[2] if b[0] == "step" else "") for b in blocks)


def test_questions_in_order_with_the_real_evidence():
    alert = {"id": "cs-lin-011", "evidence": SU, "timestamp": "2026-12-09 11:19:45", "entry_digest": "ab" * 32}
    blocks = cs.learn_blocks(alert)
    out = texts(blocks)
    heads = ["1. WHAT HAPPENED?", "2. WHAT IS IT?", "3. WHY DID IT HAPPEN?", "4. WHY DOES IT MATTER?", "5. WHAT TO DO?",
             "6. THEN RESPOND, AND WHY"]
    pos = [out.index(h) for h in heads]
    assert pos == sorted(pos)
    assert SU in out and "pam_unix(su-l:auth)" in out          # the real line and its field, read from it
    assert "It is usually harmless when:" in out and "Treat it as an attack when:" in out
    assert "cybershield --lesson abababababab" in out
    steps = [b for b in blocks if b[0] == "step"]
    assert len(steps) >= 4                                     # investigation and response steps, each copyable
    assert all(b[2].strip() for b in steps)
    # every response step is followed by its reason
    for i, b in enumerate(blocks):
        if b[0] == "step" and not b[1].startswith(("Step ", "7. PRACTISE", "Command:", "All the questions:", "Open the scenario")):
            assert blocks[i + 1][0] == "card" and blocks[i + 1][1].startswith("Why: ")


def test_every_rule_with_a_card_has_a_learn_tab():
    for rid in cs.load_learn():
        blocks = cs.learn_blocks({"id": rid, "details": "x"})
        assert blocks and blocks[0][1].startswith("1. WHAT HAPPENED?"), rid
        assert any(b[0] == "step" for b in blocks), rid


def test_unknown_rule_gives_nothing():
    assert cs.learn_blocks({"id": "cs-lin-999"}) == []


def test_response_commands_filled_from_the_alert():
    line = 'type=SYSCALL msg=audit(1796825000.100:7): syscall=257 success=yes exe="/usr/bin/tee" key="cs_persist" name="/etc/cron.d/x"'
    out = texts(cs.learn_blocks({"id": "cs-lin-014", "details": line}))
    assert "/etc/cron.d/x" in out
