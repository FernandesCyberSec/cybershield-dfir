

# --------------------------------------------------------------------------- offline import of another computer's logs (v6.0)

# Offline import (v6.0): logs copied from another computer, or a public DFIR exercise, run through the same rules and
# correlation as the live service, without installing anything there and without touching the copies. Every file is
# hashed before and after (ISO/IEC 27037:2012 §6: show the analysis did not change the evidence); the results go to a
# folder of their own and never into this computer's alert queue, because they are another computer's events.
IMPORT_SOURCES = ((re.compile(r"^auth\.log(\.\d+)?(\.gz)?$"), "/var/log/auth.log"),
                  (re.compile(r"^syslog(\.\d+)?(\.gz)?$"), "/var/log/syslog"),
                  (re.compile(r"^kern\.log(\.\d+)?(\.gz)?$"), "/var/log/kern.log"),
                  (re.compile(r"^audit\.log(\.\d+)?(\.gz)?$"), "/var/log/audit/audit.log"),
                  (re.compile(r"^fast\.log(\.\d+)?(\.gz)?$"), "/var/log/suricata/fast.log"))
IMPORT_MAX_LINES = 5_000_000


def _import_files(src):
    """[(path, watched source)] under src: known log names only, symbolic links never followed."""
    found = []
    for root, dirs, names in os.walk(src, followlinks=False):
        dirs.sort()
        for n in sorted(names):
            p = os.path.join(root, n)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            kind = next((k for rx, k in IMPORT_SOURCES if rx.match(n)), None)
            if kind:
                found.append((p, kind))
    return found


def _read_log(path):
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for line in f:
            yield line.rstrip("\n")


def import_logs(cfg, src, out_dir=None, rules=None, now=None):
    """sudo cybershield --import-logs DIR [--import-out DIR]: (ok, lines). Writes MANIFEST.sha256, detections.jsonl,
    timeline.csv (Timesketch) and SUMMARY.txt into a new folder; as root, records the import in the vault."""
    src = os.path.abspath(src)
    if not os.path.isdir(src):
        return False, [f"[ERROR] {src} is not a folder."]
    files = _import_files(src)
    if not files:
        return False, [f"[ERROR] No known logs under {src} (auth.log, syslog, kern.log, audit.log, fast.log, also .1 and .gz)."]
    before = {p: sha256_file(p) for p, _ in files}
    items, notes = [], []
    for p, kind in files:
        t = None
        for line in _read_log(p):
            if not line.strip():
                continue
            t = line_epoch(line) or t
            items.append((t or 0.0, len(items), {"source": kind, "line": line}))
            if len(items) >= IMPORT_MAX_LINES:
                notes.append(f"stopped at {IMPORT_MAX_LINES} lines: split the import")
                break
        if notes:
            break
    items.sort(key=lambda x: (x[0], x[1]))                # one clock across files, original order kept on ties
    dets = replay([i[2] for i in items], rules)
    changed = [p for p in before if sha256_file(p) != before[p]]
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now or time.time()))
    out = os.path.join(out_dir or (evidence_base(cfg) if os.geteuid() == 0 else os.getcwd()), f"IMPORT-{stamp}")
    os.makedirs(out, mode=0o700)
    manifest = "".join(f"{before[p]}  {os.path.relpath(p, src)}\n" for p, _ in files)
    _write_private(os.path.join(out, "MANIFEST.sha256"), manifest)
    _write_private(os.path.join(out, "detections.jsonl"), "".join(json.dumps(d, ensure_ascii=False) + "\n" for d in dets))
    rows = [{"t": _iso_epoch(d["time"]) or 0.0, "source": "import", "kind": d.get("id", ""),
             "severity": str(d.get("cvss", "")), "user": "", "count": 1,
             "text": f"{d.get('title', '')}: {d.get('details', '')}"[:300]} for d in dets]
    write_timeline_csv(rows, os.path.join(out, "timeline.csv"))
    span = [i[0] for i in items if i[0]]
    by_rule = {}
    for d in dets:
        k = (d.get("id", "?"), d.get("title", ""))
        n, top = by_rule.get(k, (0, 0.0))
        try:
            score = float(d.get("cvss", 0) or 0)
        except (TypeError, ValueError):
            score = 0.0
        by_rule[k] = (n + 1, max(top, score))
    summary = [f"OFFLINE IMPORT of {src}: {len(files)} file(s), {len(items)} line(s)"
               + (f", {_utc_text(min(span))} to {_utc_text(max(span))}" if span else ", no times found"),
               f"{len(dets)} detection(s) by the same rules as the live service; nothing was queued on this computer.", ""]
    summary += ["  Score  Count  Rule (most severe first)"]
    summary += [f"  {top:>5.1f} {n:>6} × {rid:<11} {title}"
                for (rid, title), (n, top) in sorted(by_rule.items(), key=lambda x: (-x[1][1], -x[1][0]))] or ["  (none)"]
    summary += ["", f"Files unchanged by the analysis: {'yes' if not changed else 'NO: ' + ', '.join(changed)} "
                f"(SHA-256 before and after; MANIFEST.sha256)",
                "Lines without a year (old syslog format) keep the time of the line before them."] + [f"Note: {n}" for n in notes]
    _write_private(os.path.join(out, "SUMMARY.txt"), "\n".join(summary) + "\n")
    if os.geteuid() == 0:
        append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Offline import {sanitize_field(os.path.basename(out), 40)}: "
                                  f"{len(files)} files, MANIFEST sha256 {hashlib.sha256(manifest.encode()).hexdigest()}, "
                                  f"{len(dets)} detections", alert=None, queue=False)
    return not changed, summary + ["", f"Results: {out} (SUMMARY.txt, detections.jsonl, timeline.csv for Timesketch)"]


def blackbox_check(cfg, runner=None, now=None):
    """The doctor's line on the black box: today's segment exists, grows, and is append-only."""
    if os.geteuid() != 0:
        return ("OK", "Black box", "run with sudo to check the copy of the logs")
    d = os.path.join(vault_paths(cfg)["dir"], "blackbox")
    today = f"blackbox-{time.strftime('%Y-%m-%d', time.gmtime(now or time.time()))}"
    try:
        segs = sorted(n for n in os.listdir(d) if n.startswith(today))
    except OSError:
        segs = []
    if not segs:
        return ("WARN", "Black box", f"no copy of today's log lines in {d} (the service writes it from v5.7.1 on)")
    p = os.path.join(d, segs[-1])
    attrs = (runner or command_output)(["lsattr", "-d", p]) or ""
    days = len({n[9:19] for n in os.listdir(d) if n.startswith("blackbox-")})
    flag = "append-only" if re.match(r"^\S*a\S*\s", attrs) else ("NOT append-only yet (cybershield-blackbox.timer sets it within 5 minutes; "
                                                                 "check: systemctl status cybershield-blackbox.timer)")
    return ("OK" if "NOT" not in flag else "WARN", "Black box",
            f"{segs[-1]} {os.path.getsize(p) / 2**20:.1f} MiB, {flag}, {days} day(s) kept outside /var/log; "
            "check it: sudo cybershield --blackbox-verify")


def blackbox_verify(cfg, key=None):
    """(ok, lines): every black-box file checked against its latest checkpoint in the vault: the first N bytes must have
    the SHA-256 recorded then. Bytes written after the last checkpoint cannot be checked yet."""
    d = os.path.join(vault_paths(cfg)["dir"], "blackbox")
    checks = {}
    for line in _read_vault_lines(vault_paths(cfg)["log"]):
        m = re.search(r"\[SEALED\] \[-\] (Black box .+?) \| PREV_HASH:", line)
        c = BLACKBOX_CHECK_RE.match(m.group(1)) if m else None
        if c:
            checks[c.group(1)] = (int(c.group(2)), int(c.group(3)), c.group(4))
    try:
        files = sorted(os.listdir(d))
    except OSError:
        return False, [f"No black box at {d} (the service writes it once it runs v5.7.0)."]
    ok, out = True, []
    for n in files:
        name = n[:-3] if n.endswith(".gz") else n
        p = os.path.join(d, n)
        if name not in checks:
            out.append(f"[INFO] {n}: no checkpoint yet (one is written every hour)")
            continue
        lines, size, want = checks[name]
        h, left = hashlib.sha256(), size
        try:
            with (gzip.open(p, "rb") if n.endswith(".gz") else open(p, "rb")) as f:
                while left > 0:
                    chunk = f.read(min(left, 1 << 20))
                    if not chunk:
                        break
                    h.update(chunk)
                    left -= len(chunk)
        except OSError as e:
            ok = False
            out.append(f"[FAIL] {n}: {e}")
            continue
        if left > 0 or h.hexdigest() != want:
            ok = False
            out.append(f"[TAMPER] {n}: the first {size} bytes no longer match the checkpoint in the vault")
        else:
            out.append(f"[OK] {n}: {lines} lines up to the last checkpoint match the vault (sha256 {want[:16]}…)")
    return ok, out


def wait_for_service(runner=command_output, sleep=time.sleep, limit=DAILY_SETTLE_SEC):
    """The daily check can start while the detection service is restarting (an install, a package upgrade restarting
    it with needrestart): seen on 2026-12-16 at 10:48, a FAIL less than a second after the service started. Waits up to
    `limit` seconds while it is activating or just stopped; a service that stays down is still reported. Returns the
    last state."""
    state = runner(["systemctl", "is-active", "cybershield-dfir.service"]).strip()
    waited = 0
    while state != "active" and waited < limit:
        sleep(1)
        waited += 1
        state = runner(["systemctl", "is-active", "cybershield-dfir.service"]).strip()
    return state
