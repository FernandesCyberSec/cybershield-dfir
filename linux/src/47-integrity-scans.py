

# --------------------------------------------------------------------------- integrity scans

def run_scan(cfg, mode="quick", fim=None, now=None):
    """Root: an on-demand scan. quick = file integrity now (persistence, keys, attributes, APT, downloads) + self-check.
    full = quick + the vault's whole hash chain + every file in Downloads re-read for AI keys and endpoints.
    Changes go to the FIM log like a scheduled scan, so the daemon raises the same alerts; the run is recorded in the vault.
    Returns (exit code, text)."""
    if mode not in SCAN_MODES:
        return 1, f"Unknown scan mode {mode!r} (quick or full)."
    if os.geteuid() != 0:
        return 1, f"A scan needs root: sudo cybershield --scan {mode}"
    started = time.monotonic()
    out = [f"CyberShield DFIR {__version__} — {mode} scan ({iso_utc()})", ""]
    fim = fim or FileIntegrityMonitor(cfg)
    changes = fim.scan(force=True)
    out.append(f"File integrity: {len(changes)} change(s) since the last scan"
               + (" (written to the FIM log; the service raises the alerts within seconds):" if changes else "."))
    out += ["  " + l.split("cybershield-fim: ", 1)[-1] for l in changes[:40]]
    if len(changes) > 40:
        out.append(f"  ... and {len(changes) - 40} more in {fim.log_path}")
    # The service scans every minute: a change made just before may already be in the log (and the baseline).
    earlier = [l for l in recent_fim_lines(fim.log_path, RECENT_FIM_SEC, now) if l not in changes]
    if earlier:
        out.append(f"Already recorded by the service in the last {RECENT_FIM_SEC // 60} min ({len(earlier)}):")
        out += ["  " + l.split("cybershield-fim: ", 1)[-1] for l in earlier[-20:]]
    results = doctor(cfg, now=now)
    bad = [(st, n, d) for st, n, d in results if st != "OK"]
    out += ["", f"Self-check: {len(results) - len(bad)} OK, {sum(1 for r in bad if r[0] == 'WARN')} warning(s), "
                f"{sum(1 for r in bad if r[0] == 'FAIL')} failure(s)" + (":" if bad else ".")]
    out += [f"  [{st}] {n}: {d}" for st, n, d in bad]
    findings = []
    if mode == "full":
        code, msg = check_vault(cfg)
        out += ["", f"Audit vault (whole chain): {msg}"]
        import glob as _glob
        files = [p for pat in dict(FIM_TARGETS)["downloads"] for p in sorted(_glob.glob(pat)) if os.path.isfile(p)]
        for p in files:
            verdict, found, _ = ai_indicators(p)
            if verdict:
                findings.append(f"  {verdict:<13} {p}  ({', '.join(found)})")
        out += ["", f"Downloads re-read for AI keys and endpoints: {len(files)} file(s), {len(findings)} with indicators"
                    + (":" if findings else ".")] + findings
        if code == 2:
            bad.append(("FAIL", "vault", msg))
    secs = time.monotonic() - started
    out += ["", f"Done in {secs:.1f} s."]
    who = sanitize_field(_acting_user(), 64)
    append_tamper_evident_log(cfg, 0.0, "CONFIG", "-", f"{mode.capitalize()} scan by {who}: {len(changes)} change(s), "
                              f"{len(bad)} self-check issue(s)" + (f", {len(findings)} download(s) with AI indicators"
                                                                    if mode == "full" else ""), queue=False)
    return (2 if any(st == "FAIL" for st, _, _ in bad) else 1 if bad or changes or findings else 0), "\n".join(out)


def request_scan(mode):
    """From the (unprivileged) dashboard: run a scan as root through polkit. Returns (exit code, text)."""
    cmd = [sys.executable, os.path.abspath(__file__), "--scan", mode]
    if os.geteuid() == 0:
        return run_scan(load_config(), mode)
    pkexec = shutil.which("pkexec")
    if not pkexec:
        return 1, f"pkexec is not available. Run in a terminal: sudo cybershield --scan {mode}"
    try:
        r = subprocess.run([pkexec] + cmd, capture_output=True, text=True, timeout=900)
    except Exception as e:  # noqa: BLE001
        return 1, str(e)
    if r.returncode in (126, 127) and not r.stdout:
        return 1, "Authorisation cancelled or refused."
    return r.returncode, (r.stdout or r.stderr).strip() or f"exit code {r.returncode}"


def request_seal(path, cfg):
    """From the GUI: seal the report in the vault through polkit (the vault key is root-only)."""
    if os.geteuid() == 0:
        return seal_report(path, cfg)
    pkexec = shutil.which("pkexec")
    if not pkexec:
        return False, f"Not sealed: pkexec is not available. Run: sudo cybershield --seal-report '{path}'"
    try:
        r = subprocess.run([pkexec, sys.executable, os.path.abspath(__file__), "--seal-report", path],
                           capture_output=True, text=True, timeout=180)
    except Exception as e:  # noqa: BLE001
        return False, f"Not sealed: {e}"
    return r.returncode == 0, (r.stdout or r.stderr).strip() or f"exit code {r.returncode}"
