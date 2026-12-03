#!/usr/bin/env python3
"""
Adversary emulation for CyberShield DFIR: run Atomic Red Team tests in a disposable lab VM and measure,
from CyberShield's own SIEM export, which rules fired for each test.

    python3 emulation/run_emulation.py --list
    python3 emulation/run_emulation.py --dry-run
    sudo python3 emulation/run_emulation.py --i-am-in-a-disposable-vm            (Linux VM)
    python  emulation\\run_emulation.py --i-am-in-a-disposable-vm                 (elevated, Windows VM)

Results go to emulation/results/<host>-<platform>-<UTC>.md and .json.
These tests really create accounts, change sudoers and clear logs: take a VM snapshot first.
See docs/EMULATION.md.
"""
import argparse
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DEFAULT_PLAN = os.path.join(HERE, "plan.json")
IS_WINDOWS = os.name == "nt"
PLATFORM = "windows" if IS_WINDOWS else "linux"
HOME = os.path.expanduser("~")


def default_siem_path():
    if IS_WINDOWS:
        return os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "CyberShield-Vault", "cybershield-siem.jsonl")
    return "/var/lib/cybershield-vault/cybershield-siem.jsonl"


def default_module_path():
    base = r"C:\AtomicRedTeam" if IS_WINDOWS else os.path.join(HOME, "AtomicRedTeam")
    return os.path.join(base, "invoke-atomicredteam", "Invoke-AtomicRedTeam.psd1")


def default_atomics_path():
    return os.path.join(r"C:\AtomicRedTeam" if IS_WINDOWS else os.path.join(HOME, "AtomicRedTeam"), "atomics")


def load_plan(path, only=None, platform_name=PLATFORM):
    with open(path, "r", encoding="utf-8") as f:
        plan = json.load(f)
    tests = [t for t in plan["tests"] if t["platform"] == platform_name]
    if only:
        wanted = set(only)
        tests = [t for t in tests if t["id"] in wanted]
        missing = wanted - {t["id"] for t in tests}
        if missing:
            raise SystemExit(f"Unknown test id(s) for {platform_name}: {', '.join(sorted(missing))}")
    return tests


# ---------------------------------------------------------------- measuring

def siem_size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def read_new_rule_ids(path, offset):
    """Rule ids of SIEM export lines written after `offset` bytes."""
    fired = []
    try:
        with open(path, "rb") as f:
            f.seek(offset)
            data = f.read()
    except OSError:
        return fired
    for raw in data.splitlines():
        try:
            rid = json.loads(raw.decode("utf-8")).get("rule_id")
        except (ValueError, UnicodeDecodeError):
            continue
        if rid:
            fired.append(rid)
    return fired


def classify(expected, fired):
    """DETECTED / PARTIAL / MISSED, or GAP-CONFIRMED / UNEXPECTED-DETECTION for documented gaps."""
    expected, fired_set = list(expected), set(fired)
    extra = sorted(fired_set - set(expected))
    if not expected:
        return ("UNEXPECTED-DETECTION" if fired_set else "GAP-CONFIRMED"), extra
    hit = [e for e in expected if e in fired_set]
    if len(hit) == len(expected):
        return "DETECTED", extra
    return ("PARTIAL" if hit else "MISSED"), extra


# ---------------------------------------------------------------- running

def ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def atomic_command(test, module, atomics, action):
    a = test["atomic"]
    args = f"{test['technique']} -TestGuids {a['guid']} -PathToAtomicsFolder {ps_quote(atomics)}"
    if a.get("input_args"):
        pairs = "; ".join(f"{k} = {ps_quote(v)}" for k, v in a["input_args"].items())
        args += f" -InputArgs @{{ {pairs} }}"
    extra = {"prereqs": " -GetPrereqs", "run": "", "cleanup": " -Cleanup"}[action]
    return f"$ErrorActionPreference = 'Continue'; Import-Module {ps_quote(module)} -Force; Invoke-AtomicTest {args}{extra}"


def powershell():
    return shutil.which("pwsh") or (shutil.which("powershell") if IS_WINDOWS else None)


def run(cmd, timeout=600):
    """Returns (exit code, combined output tail)."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, ((r.stdout or "") + (r.stderr or ""))[-1500:]
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"


def shell_command(command):
    if IS_WINDOWS:
        return [powershell() or "powershell", "-NoProfile", "-NonInteractive", "-Command", command]
    return ["bash", "-c", command]


def missing_requirements(test):
    missing = []
    for req in (test.get("custom") or {}).get("requires", []):
        if req == "sshd":
            if not (shutil.which("sshd") or os.path.exists("/usr/sbin/sshd")):
                missing.append("openssh-server")
        elif not shutil.which(req):
            missing.append(req)
    return missing


def backup_files(paths):
    saved = {}
    for p in paths:
        with open(p, "rb") as f:
            saved[p] = (f.read(), os.stat(p).st_mode & 0o7777)
    return saved


def restore_files(saved):
    notes = []
    for p, (data, mode) in saved.items():
        with open(p, "wb") as f:
            f.write(data)
        os.chmod(p, mode)
        if p == "/etc/sudoers" and shutil.which("visudo"):
            code, out = run(["visudo", "-c", "-f", p], timeout=30)
            notes.append(f"{p} restored, visudo -c: {'OK' if code == 0 else 'FAILED ' + out.strip()}")
        else:
            notes.append(f"{p} restored")
    return notes


def run_test(test, args):
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    result = {"id": test["id"], "technique": test["technique"], "name": test["name"], "expected": test["expect"],
              "started": started, "notes": [test["note"]] if test.get("note") else []}
    missing = missing_requirements(test)
    if missing:
        result.update(outcome="SKIPPED", fired=[], extra=[], notes=result["notes"] + [f"missing: {', '.join(missing)}"])
        return result
    saved = backup_files(test.get("restore_files", [])) if not args.dry_run else {}
    offset = siem_size(args.siem)
    if "atomic" in test:
        ps = powershell() or "pwsh"
        steps = [("prereqs", atomic_command(test, args.module, args.atomics, "prereqs")),
                 ("run", atomic_command(test, args.module, args.atomics, "run"))]
        cleanup = atomic_command(test, args.module, args.atomics, "cleanup")
        commands = [(name, [ps, "-NoProfile", "-NonInteractive", "-Command", c]) for name, c in steps]
        cleanup_cmd = [ps, "-NoProfile", "-NonInteractive", "-Command", cleanup]
    else:
        commands = [("run", shell_command(test["custom"]["command"]))]
        cleanup_cmd = None
    if args.dry_run:
        result.update(outcome="DRY-RUN", fired=[], extra=[],
                      commands=[" ".join(c) for _, c in commands] + ([" ".join(cleanup_cmd)] if cleanup_cmd else []))
        return result
    try:
        for name, cmd in commands:
            code, out = run(cmd)
            if code != 0:
                result["notes"].append(f"{name} exited {code}: {out.strip()[-300:]}")
        time.sleep(args.wait)  # the engines poll every 3-4 s and correlate over seconds
        fired = read_new_rule_ids(args.siem, offset)
    finally:
        if cleanup_cmd:
            code, out = run(cleanup_cmd)
            if code != 0:
                result["notes"].append(f"cleanup exited {code}: {out.strip()[-300:]}")
        result["notes"].extend(restore_files(saved))
    outcome, extra = classify(test["expect"], fired)
    result.update(outcome=outcome, fired=sorted(set(fired)), extra=extra)
    return result


# ---------------------------------------------------------------- safety & report

def looks_virtual():
    """Best-effort check that we are inside a VM; returns (bool, description)."""
    if IS_WINDOWS:
        code, out = run([powershell() or "powershell", "-NoProfile", "-Command",
                         "(Get-CimInstance Win32_ComputerSystem | ForEach-Object { $_.Manufacturer + ' ' + $_.Model })"], timeout=60)
        text = out.strip()
        markers = ("virtual", "vmware", "kvm", "qemu", "xen", "hyper-v", "parallels", "bochs")
        return any(m in text.lower() for m in markers), text or "unknown"
    if shutil.which("systemd-detect-virt"):
        code, out = run(["systemd-detect-virt"], timeout=30)
        return code == 0 and out.strip() not in ("", "none"), out.strip() or "none"
    return False, "systemd-detect-virt not available"


def is_admin():
    if IS_WINDOWS:
        code, _ = run(["net", "session"], timeout=30)
        return code == 0
    return os.geteuid() == 0


def write_report(results, args):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    host = socket.gethostname()
    os.makedirs(args.report_dir, exist_ok=True)
    base = os.path.join(args.report_dir, f"{host}-{PLATFORM}-{stamp}")
    meta = {"host": host, "platform": PLATFORM, "os": platform.platform(), "generated": stamp, "results": results}
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    counts = {}
    for r in results:
        counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
    lines = [f"# CyberShield DFIR emulation results ({PLATFORM})", "",
             f"- Host: `{host}` ({meta['os']})", f"- Generated (UTC): {stamp}",
             "- Summary: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), "",
             "| Test | ATT&CK | Expected | Fired | Outcome | Notes |", "| :--- | :--- | :--- | :--- | :--- | :--- |"]
    for r in results:
        notes = "; ".join(n.replace("|", "/") for n in r.get("notes", []))
        lines.append(f"| {r['id']} — {r['name']} | {r['technique']} | {', '.join(r['expected']) or '(none: known gap)'} | "
                     f"{', '.join(r.get('fired', [])) or '-'} | **{r['outcome']}** | {notes} |")
    with open(base + ".md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return base


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run Atomic Red Team tests in a lab VM and measure CyberShield detections.")
    ap.add_argument("--plan", default=DEFAULT_PLAN)
    ap.add_argument("--only", nargs="+", metavar="ID", help="run only these test ids")
    ap.add_argument("--list", action="store_true", help="list the tests for this platform and exit")
    ap.add_argument("--dry-run", action="store_true", help="show the commands without running anything")
    ap.add_argument("--i-am-in-a-disposable-vm", dest="vm_ack", action="store_true",
                    help="required to run: the tests really change the system")
    ap.add_argument("--allow-bare-metal", action="store_true", help="skip the virtual-machine check (not recommended)")
    ap.add_argument("--siem", default=default_siem_path(), help="CyberShield SIEM export (JSON lines)")
    ap.add_argument("--module", default=default_module_path(), help="Invoke-AtomicRedTeam module (.psd1)")
    ap.add_argument("--atomics", default=default_atomics_path(), help="atomics folder")
    ap.add_argument("--wait", type=float, default=12.0, help="seconds to wait for detections after each test")
    ap.add_argument("--report-dir", default=os.path.join(HERE, "results"))
    args = ap.parse_args(argv)

    tests = load_plan(args.plan, args.only)
    if args.list:
        for t in tests:
            print(f"{t['id']:<28} {t['technique']:<10} expect={','.join(t['expect']) or '(gap)'}  {t['name']}")
        return 0
    if not args.dry_run:
        if not args.vm_ack:
            print("Refusing to run: these tests create accounts, edit sudoers and clear logs.\n"
                  "Run them in a disposable VM with a snapshot and add --i-am-in-a-disposable-vm.", file=sys.stderr)
            return 2
        virtual, what = looks_virtual()
        if not virtual and not args.allow_bare_metal:
            print(f"Refusing to run: this does not look like a virtual machine ({what}).", file=sys.stderr)
            return 2
        if not is_admin():
            print("Run as root (Linux) or from an elevated prompt (Windows).", file=sys.stderr)
            return 2
        if any("atomic" in t for t in tests):
            if not powershell():
                print("PowerShell is required for Atomic Red Team (install pwsh). See docs/EMULATION.md.", file=sys.stderr)
                return 2
            if not os.path.exists(args.module):
                print(f"Invoke-AtomicRedTeam not found at {args.module}. See docs/EMULATION.md.", file=sys.stderr)
                return 2
        if not os.path.exists(args.siem):
            print(f"CyberShield SIEM export not found at {args.siem}: is CyberShield installed and running?", file=sys.stderr)
            return 2

    results = []
    for t in tests:
        print(f"[{t['id']}] {t['name']} ...", flush=True)
        r = run_test(t, args)
        results.append(r)
        print(f"    -> {r['outcome']}  fired={','.join(r.get('fired', [])) or '-'}", flush=True)
        for c in r.get("commands", []):
            print(f"       $ {c}")
    if args.dry_run:
        return 0
    base = write_report(results, args)
    print(f"\nReport: {base}.md")
    return 0 if all(r["outcome"] in ("DETECTED", "GAP-CONFIRMED", "SKIPPED") for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
