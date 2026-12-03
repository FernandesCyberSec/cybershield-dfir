#!/usr/bin/env python3
"""
Validate the CyberShield rules inside YOUR Wazuh manager: every event in test_events.jsonl is sent to
wazuh-logtest, and the Wazuh rule that fires must be the expected one.

    python3 integrations/wazuh/logtest.py --compose-dir ~/wazuh-docker/single-node

Needs the single-node Docker stack running and cybershield_rules.xml installed (see README.md).
"""
import argparse
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def fired_rule(output):
    """Last 'id' reported in wazuh-logtest's rule-matching phase."""
    phase = output.split("Phase 3", 1)[-1] if "Phase 3" in output else ""
    ids = re.findall(r"\bid:\s*'(\d+)'", phase)
    return int(ids[-1]) if ids else None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--compose-dir", required=True, help="wazuh-docker/single-node directory")
    ap.add_argument("--service", default="wazuh.manager")
    a = ap.parse_args(argv)
    failures = 0
    with open(os.path.join(HERE, "test_events.jsonl"), encoding="utf-8") as f:
        tests = [json.loads(l) for l in f if l.strip()]
    for t in tests:
        r = subprocess.run(["docker", "compose", "exec", "-T", a.service, "/var/ossec/bin/wazuh-logtest"],
                           input=json.dumps(t["event"]) + "\n", capture_output=True, text=True,
                           cwd=os.path.expanduser(a.compose_dir), timeout=120)
        got = fired_rule(r.stdout + r.stderr)
        ok = got == t["expect"]
        failures += not ok
        print(f"[{'PASS' if ok else 'FAIL'}] {t['note']}: expected {t['expect']}, got {got}")
        if not ok and got is None:
            print("       wazuh-logtest output:\n       " + (r.stdout + r.stderr).strip().replace("\n", "\n       ")[-1200:])
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
