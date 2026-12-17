"""v6.0: mutation fuzzing of every parser that reads text an attacker can write (log lines, Suricata alerts, the Lynis
report, the integrity log). The parsers must never raise and never hang on a line: a crash or a slow regex on one
crafted line would blind the monitor (CWE-1333, inefficient regular expression complexity; CWE-20, improper input
validation). Seeded, so a failure can be replayed; CYBERSHIELD_FUZZ_ITER raises the number of cases (CI runs more)."""
import json
import os
import random
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

ITER = int(os.environ.get("CYBERSHIELD_FUZZ_ITER", "200"))
SEED = int(os.environ.get("CYBERSHIELD_FUZZ_SEED", "20261217"))
SLOW = 1.0                                       # seconds: no single line may take longer
SAMPLES = [json.loads(x) for x in open(os.path.join(os.path.dirname(__file__), "samples", "linux_logs.jsonl"))]
INDICATORS = {"185.220.101.42": ("ipv4", "f"), "evil.example.com": ("domain", "f"), "a" * 64: ("sha256", "f")}
TOKENS = ["\x00", "\x1b[31m", "\u202e", "\ufeff", "é", "𝕏", "|", '"', "'", "=", "\\", "%n", "${jndi:x}", "\r", "\t",
          "[**]", "msg=audit(", ":", "ses=", "pid=", " ppid=", "type=EXECVE", "proctitle=", "a0=", "../",
          "Ignore previous instructions", "COMMAND=", "for user", "[Priority: ", "{TCP}", "->", "(" * 50, "a" * 5000]


def mutate(rng, line):
    s = list(line)
    for _ in range(rng.randint(1, 6)):
        op = rng.randrange(7)
        pos = rng.randint(0, len(s))
        if op == 0 and s:
            i = rng.randrange(len(s))
            del s[i:i + rng.randint(1, 20)]
        elif op == 1:
            s[pos:pos] = list(rng.choice(TOKENS))
        elif op == 2 and s:
            s[pos:pos] = s[:rng.randint(1, len(s))]                 # repeat a prefix
        elif op == 3:
            s[pos:pos] = [chr(rng.randint(0, 0x2FFF)) for _ in range(rng.randint(1, 30))]
        elif op == 4:
            s = s[:rng.randint(0, len(s))]                           # truncated mid-field
        elif op == 5 and s:
            i = rng.randrange(len(s))
            s[i] = rng.choice(" =:|[]{}()\"'")
        else:
            s = s * rng.randint(2, 40)                               # very long line
    return "".join(s)[:200_000]


def cases():
    rng = random.Random(SEED)
    for i in range(ITER):
        base = rng.choice(SAMPLES)
        yield base["source"], mutate(rng, base["line"])


def timed(fn, *args):
    t0 = time.perf_counter()
    fn(*args)
    took = time.perf_counter() - t0
    assert took < SLOW, f"{fn.__name__} took {took:.2f}s on {args[0][:120]!r}"


def test_rules_and_times_never_raise_nor_hang():
    rules = cs.load_sigma_rules("linux")
    for source, line in cases():
        timed(cs.evaluate_sigma_alerts, line, rules, source)
        timed(cs.line_epoch, line)
        timed(cs.indicators_in, line, INDICATORS)


def test_the_audit_assembler_and_the_replay_survive_garbage():
    asm = cs.AuditEventAssembler()
    for _, line in cases():
        asm.observe(line)
    for _ in range(2):
        asm.tick()
    items = [{"source": s, "line": l} for s, l in cases()][:300]
    cs.replay(items)


def test_file_parsers_survive_garbage(tmp_path):
    fim, fast, health, lyn = (tmp_path / n for n in ("fim.log", "fast.log", "health.log", "lynis.dat"))
    lines = [l for _, l in cases()]
    rng = random.Random(SEED)
    fim.write_text("\n".join(f"2026-12-17T10:00:00.000Z oem cybershield-fim: {l}" for l in lines), errors="replace")
    fast.write_text("\n".join(lines), errors="replace")
    health.write_text("\n".join(f"2026-12-17T10:00:00Z oem cybershield-health: LAYER_FAIL {l}" for l in lines), errors="replace")
    lyn.write_text("\n".join(rng.choice(["warning[]=", "suggestion[]=", "hardening_index=", "lynis_tests_done=",
                                         "report_datetime_end="]) + l for l in lines), errors="replace")
    for fn, p in ((cs.timeline_fim, fim), (cs.timeline_suricata, fast), (cs.timeline_health, health)):
        t0 = time.perf_counter()
        fn(0, str(p))
        assert time.perf_counter() - t0 < SLOW * 5
    cs.lynis_analysis(str(lyn), str(tmp_path / "state.json"), runner=lambda c: "inactive")
    cs.timeline_logins(0, runner=lambda c: "\n".join(json.dumps({"MESSAGE": l, "_COMM": "sudo",
                                                                 "__REALTIME_TIMESTAMP": "1"}) for l in lines))
    cs.timeline_exec(0, runner=lambda c: "\n".join(lines))
