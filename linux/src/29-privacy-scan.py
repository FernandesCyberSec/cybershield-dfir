

# --------------------------------------------------------------------------- privacy scan (v4.31)

PERSONAL_EXT = {".pdf", ".doc", ".docx", ".odt", ".rtf", ".xls", ".xlsx", ".ods", ".csv", ".ppt", ".pptx", ".odp",
                ".jpg", ".jpeg", ".png", ".heic", ".gif", ".webp", ".mp4", ".mov", ".mkv", ".avi", ".mp3", ".m4a",
                ".kdbx", ".pem", ".key", ".p12", ".pfx", ".ovpn", ".eml", ".zip", ".7z", ".tar", ".gz"}
VM_DISK_EXT = {".vdi", ".vmdk", ".qcow2", ".vhd", ".vhdx", ".ova", ".iso"}
PRIVACY_SKIP_DIRS = {".cache", ".mozilla", ".thunderbird", ".config", ".var", ".vscode", ".java", ".dotnet", ".npm",
                     ".cargo", ".rustup", ".gradle", ".m2", "node_modules", "snap", ".git", "__pycache__", ".ZAP"}
PRIVACY_MAX_FILES = 200_000
DOWNLOADS_OLD_DAYS = 30


def encrypted_mounts(probe):
    """Mount points of encrypted filesystems (dm-crypt: LUKS or VeraCrypt), from /proc/mounts and /sys."""
    out = []
    for line in (probe.read("/proc/mounts") or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].startswith("/dev/"):
            continue
        src, mnt = parts[0], parts[1].replace("\\040", " ")
        name = os.path.basename(src)
        dm = name if name.startswith("dm-") else None
        if src.startswith("/dev/mapper/") and probe.root == "/":
            dm = os.path.basename(os.path.realpath(src))
        uuid = (probe.read(f"/sys/class/block/{dm}/dm/uuid") or "") if dm and dm.startswith("dm-") else ""
        if uuid.startswith("CRYPT-") or name.startswith(("veracrypt", "luks-")):
            out.append(mnt)
    return out


def _under(path, mounts):
    return any(path == m or path.startswith(m.rstrip("/") + "/") for m in mounts)


def privacy_scan(probe=None, home=None):
    """What personal data sits outside encryption in a home folder, and where it leaks: dict of findings."""
    import pwd
    probe = probe or HostProbe()
    if home is None:
        try:
            home = pwd.getpwnam(probe.user).pw_dir
        except KeyError:
            home = os.path.expanduser("~")
    root_home = probe.path(home)
    enc = encrypted_mounts(probe)
    home_encrypted = _under(home, enc) or "/" in enc
    res = {"home": home, "encrypted_mounts": enc, "home_encrypted": home_encrypted, "personal": {}, "vm": {},
           "protected_links": [], "trash": (0, 0), "thumbnails": (0, 0), "recent": 0, "downloads_old": (0, 0),
           "swap": [], "app_history": [], "truncated": False}
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root_home):
        rel = os.path.relpath(dirpath, root_home)
        top = rel.split(os.sep)[0] if rel != "." else "."
        keep = []
        for d in dirnames:
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                target = os.path.realpath(full)
                if _under(target, enc) and rel in (".", "Desktop"):
                    res["protected_links"].append((d if rel == "." else os.path.join(rel, d), target))
                continue
            if d in PRIVACY_SKIP_DIRS or d.startswith("."):       # program data; the Trash is counted below
                continue
            keep.append(d)
        dirnames[:] = keep
        for f in filenames:
            full = os.path.join(dirpath, f)
            if os.path.islink(full):
                if rel in (".", "Desktop") and _under(os.path.realpath(full), enc):
                    res["protected_links"].append((os.path.join(rel, f) if rel != "." else f, os.path.realpath(full)))
                continue
            seen += 1
            if seen > PRIVACY_MAX_FILES:
                res["truncated"] = True
                break
            ext = os.path.splitext(f)[1].lower()
            bucket = res["personal"] if ext in PERSONAL_EXT else res["vm"] if ext in VM_DISK_EXT else None
            if bucket is not None:
                try:
                    size = os.path.getsize(full)
                except OSError:
                    continue
                n, s = bucket.get(top, (0, 0))
                bucket[top] = (n + 1, s + size)
        if res["truncated"]:
            break

    def count(path):
        n = s = 0
        for dp, _, fs in os.walk(os.path.join(root_home, path)):
            for f in fs:
                try:
                    s += os.path.getsize(os.path.join(dp, f))
                    n += 1
                except OSError:
                    pass
        return n, s
    res["trash"] = count(".local/share/Trash/files")
    res["thumbnails"] = count(".cache/thumbnails")
    try:
        with open(os.path.join(root_home, ".local/share/recently-used.xbel"), "r", encoding="utf-8", errors="replace") as f:
            res["recent"] = f.read().count("<bookmark ")
    except OSError:
        pass
    n = s = 0
    for dp, _, fs in os.walk(os.path.join(root_home, "Downloads")):
        for f in fs:
            try:
                st = os.stat(os.path.join(dp, f))
            except OSError:
                continue
            if probe.now - st.st_mtime > DOWNLOADS_OLD_DAYS * 86400:
                n, s = n + 1, s + st.st_size
    res["downloads_old"] = (n, s)
    for line in (probe.read("/proc/swaps") or "").splitlines()[1:]:
        dev = line.split()[0] if line.split() else ""
        if dev and not (dev.startswith("/dev/mapper/") or dev.startswith("/dev/dm-") or "/" in enc):
            res["swap"].append(dev)
    conf = os.path.join(root_home, ".config/opensnitch/settings.conf")
    try:
        text = open(conf, "r", encoding="utf-8", errors="replace").read()
        m = re.search(r"^\[database\].*?^type=(\d)", text, re.M | re.S)
        db = re.search(r"^\[database\].*?^file=(.+)$", text, re.M | re.S)
        if m and m.group(1) == "1" and db and not _under(db.group(1).strip(), enc):
            res["app_history"].append(("OpenSnitch connection history", db.group(1).strip()))
    except OSError:
        pass
    for profile in ("Firefox", "Thunderbird"):
        d = os.path.join(root_home, ".mozilla/firefox" if profile == "Firefox" else ".thunderbird")
        if os.path.isdir(d) and not home_encrypted:
            res["app_history"].append((f"{profile} profile (history, saved logins, mail)", d.replace(root_home, home, 1)))
    return res


def _sz(n):
    return f"{n / 2**30:.1f} GiB" if n >= 2**30 else f"{n / 2**20:.1f} MiB" if n >= 2**20 else f"{n // 1024} KiB"


def privacy_text(res):
    enc = res["encrypted_mounts"]
    out = ["PRIVACY SCAN — personal data outside encryption, and where it leaks (read-only; nothing was changed)", "",
           "Encrypted volumes mounted: " + (", ".join(enc) if enc else "none"),
           f"Home folder {res['home']}: " + ("on an encrypted volume" if res["home_encrypted"] else "NOT encrypted"), ""]
    if res["protected_links"]:
        out.append("PROTECTED (links into an encrypted volume)")
        out += [f"  {name} -> {target}" for name, target in sorted(res["protected_links"])]
        out.append("")
    if not res["home_encrypted"]:
        items = sorted(res["personal"].items(), key=lambda kv: -kv[1][1])
        out.append("PERSONAL FILES OUTSIDE ENCRYPTION (documents, photos, videos, keys, archives), by folder")
        out += [f"  {_sz(s):>10}  {n:>6} files  ~/{top if top != '.' else ''}" for top, (n, s) in items[:15]] or ["  none found"]
        if res["vm"]:
            out += ["", "VIRTUAL MACHINE DISKS AND ISO IMAGES OUTSIDE ENCRYPTION (they can hold anything typed or saved in them)"]
            out += [f"  {_sz(s):>10}  {n:>6} files  ~/{top}" for top, (n, s) in sorted(res["vm"].items(), key=lambda kv: -kv[1][1])]
        out.append("")
    leaks = [("Trash (deleted files are still on the disk)", res["trash"]), ("Thumbnails (previews of photos and documents)",
             res["thumbnails"]), (f"Downloads older than {DOWNLOADS_OLD_DAYS} days", res["downloads_old"])]
    out.append("LEAKS")
    for label, (n, s) in leaks:
        out.append(f"  {'[!]' if n else '[ok]'} {label}: {n} files, {_sz(s)}")
    out.append(f"  {'[!]' if res['recent'] else '[ok]'} Recently opened files list: {res['recent']} entries (names and paths)")
    out.append(f"  {'[!]' if res['swap'] else '[ok]'} Swap: " + (", ".join(res["swap"]) + " is not encrypted (memory, including open "
               "documents, can be written there)" if res["swap"] else "none outside encryption"))
    for label, path in res["app_history"]:
        out.append(f"  [!] {label}: {path}")
    out += ["", "WHAT TO DO (each command only affects what it names)",
            "  Move personal folders into the encrypted volume and leave a link (keep ~/Downloads: CyberShield watches it).",
            "  Empty the Trash, then release the freed blocks:   gio trash --empty && sudo fstrim -v /",
            "  Clear thumbnails and the recent-files list:      rm -rf ~/.cache/thumbnails/* && rm -f ~/.local/share/recently-used.xbel",
            "  Protect what cannot move: a primary password in Firefox and Thunderbird, a passphrase on SSH keys.",
            "Related control: cybershield --controls CTL-PRIVATEDATA. Teaching aid, not part of the evidence. MIT License | no warranty."]
    if res["truncated"]:
        out.insert(5, f"(Scan stopped after {PRIVACY_MAX_FILES} files: results are partial.)")
    return "\n".join(out)


def personal_outside(res):
    """(files, bytes) of personal files outside encryption, Trash included."""
    if res["home_encrypted"]:
        return 0, 0
    n = sum(v[0] for v in res["personal"].values()) + res["trash"][0]
    s = sum(v[1] for v in res["personal"].values()) + res["trash"][1]
    return n, s


PRIVATEDATA_FEW_FILES = 25


def _ctl_privatedata(probe, ctl):
    res = privacy_scan(probe)
    n, s = personal_outside(res)
    links = len(res["protected_links"])
    if res["home_encrypted"]:
        return "PASS", "the home folder is on an encrypted volume"
    if not res["encrypted_mounts"]:
        return "FAIL", f"no encrypted volume mounted; {n} personal file(s) ({_sz(s)}) in the home folder and Trash"
    detail = f"{links} folder(s) or file(s) linked into an encrypted volume; {n} personal file(s) ({_sz(s)}) still outside"
    leaks = [k for k, v in (("Trash", res["trash"][0]), ("thumbnails", res["thumbnails"][0]), ("swap", len(res["swap"]))) if v]
    detail += (f"; leaks: {', '.join(leaks)} (cybershield --privacy-scan)" if leaks else "")
    if links and n <= PRIVATEDATA_FEW_FILES and not res["trash"][0]:
        return "PASS", detail
    return ("PARTIAL" if links else "FAIL"), detail


CONTROL_CHECKS = {"updates": _ctl_updates, "autoupdate": _ctl_autoupdate, "eol": _ctl_eol, "encryption": _ctl_encryption,
                  "firewall": _ctl_firewall, "remote": _ctl_remote, "backup": _ctl_backup, "screenlock": _ctl_screenlock,
                  "admin": _ctl_admin, "monitoring": _ctl_monitoring, "apparmor": _ctl_apparmor,
                  "privatedata": _ctl_privatedata, "sudomfa": _ctl_sudomfa,
                  "smart": _ctl_smart}


CONTROL_TYPES = ("preventive", "detective", "corrective", "recovery")
SCENARIO_FIELDS = ("asset", "vulnerability", "cause", "event", "consequence", "impact_why", "early_warning", "physical")
TREATMENT_OPTIONS = ("mitigate", "transfer", "accept", "avoid")


def control_problems(data, refs, rule_ids=None):
    """Why a controls file could not be used by this engine (empty list = valid)."""
    problems, seen = [], set()
    if not data.get("controls"):
        return ["controls: no controls"]
    for c in data["controls"]:
        cid = c.get("id", "?")
        if cid in seen:
            problems.append(f"control {cid}: duplicate id")
        seen.add(cid)
        if c.get("check") == "declared":
            if not c.get("question") or not set(c.get("answers", {})) == set(DECLARED_ANSWERS) \
                    or not set(c["answers"].values()) <= set(CONTROL_CREDIT):
                problems.append(f"control {cid}: a declared control needs a question and answers yes/partly/no -> PASS/PARTIAL/FAIL")
        elif c.get("check") not in CONTROL_CHECKS:
            problems.append(f"control {cid}: unknown check {c.get('check')!r} (this engine knows {', '.join(CONTROL_CHECKS)})")
        if c.get("weight") not in (1, 2, 3):
            problems.append(f"control {cid}: weight must be 1, 2 or 3")
        if c.get("insurer") is not None and not (isinstance(c["insurer"], str) and c["insurer"].strip()):
            problems.append(f"control {cid}: insurer must be a non-empty text")
        missing = [r for r in c.get("refs", []) if r not in refs.get("refs", {})]
        if missing or not c.get("refs"):
            problems.append(f"control {cid}: unknown or no references {missing}")
        for fx in c.get("fix", []):
            if PLACEHOLDER_RE.search(fx.get("cmd", "")) or any(p.search(fx.get("cmd", "")) for p in DANGEROUS_COMMAND_RES):
                problems.append(f"control {cid}: fix '{fx.get('title', '')[:40]}' has a placeholder or a refused command")
        for k in ("title", "why", "evidence"):
            if not c.get(k):
                problems.append(f"control {cid}: no {k}")
        if c.get("type") not in CONTROL_TYPES or not isinstance(c.get("test_every_days"), int) or not 1 <= c["test_every_days"] <= 365:
            problems.append(f"control {cid}: type must be one of {', '.join(CONTROL_TYPES)} and test_every_days 1-365")
    for sc in data.get("scenarios", []):
        sid = sc.get("id", "?")
        if sc.get("likelihood") not in range(1, 6) or sc.get("impact") not in range(1, 6) or not sc.get("threat"):
            problems.append(f"scenario {sid}: likelihood and impact 1-5 and a threat are required")
        for c in sc.get("controls", []):
            if c.get("id") not in seen or c.get("on") not in ("likelihood", "impact") or not 0 < float(c.get("by", 0)) <= 3:
                problems.append(f"scenario {sid}: bad control entry {c}")
        missing = [k for k in SCENARIO_FIELDS if not (isinstance(sc.get(k), str) and sc[k].strip())]
        if missing:
            problems.append(f"scenario {sid}: missing {', '.join(missing)}")
        if set((sc.get("treatments") or {})) != set(TREATMENT_OPTIONS):
            problems.append(f"scenario {sid}: treatments must explain {', '.join(TREATMENT_OPTIONS)}")
        if rule_ids is not None and set(sc.get("rules", [])) - set(rule_ids):
            problems.append(f"scenario {sid}: unknown rules {sorted(set(sc.get('rules', [])) - set(rule_ids))}")
    sids = {sc.get("id") for sc in data.get("scenarios", [])}
    for a in data.get("assets", []):
        aid = a.get("id", "?")
        if not re.fullmatch(r"AST-[A-Z0-9-]+", str(aid)) or not a.get("title") or not a.get("mbco"):
            problems.append(f"asset {aid}: id AST-..., title and mbco are required")
        if set(a.get("scenarios", [])) - sids or set(a.get("controls", [])) - seen:
            problems.append(f"asset {aid}: unknown scenarios or controls")
        nums = [a.get("rto_h"), a.get("mtpd_h")] + ([a.get("rpo_h")] if a.get("has_rpo") else [])
        if not all(isinstance(x, (int, float)) and x >= 0 for x in nums) or a["rto_h"] > a["mtpd_h"]:
            problems.append(f"asset {aid}: rto_h, mtpd_h (and rpo_h for data) must be hours >= 0 with rto_h <= mtpd_h")
    return problems


def risk_profile_path(user=None):
    import pwd
    user = user or os.environ.get("SUDO_USER") or getpass.getuser()
    try:
        home = pwd.getpwnam(user).pw_dir
    except KeyError:
        home = os.path.expanduser("~")
    return os.path.join(home, ".config", "cybershield", "risk-profile.json")


def load_risk_profile(path=None):
    try:
        with open(path or risk_profile_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_risk_profile(answers, path=None, now=None, extra=None):
    """Writes the declared answers (and, with `extra`, other keys such as treatments and appetite), keeping what is
    already in the file."""
    path = path or risk_profile_path()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    data = load_risk_profile(path)
    if answers is not None:
        data.update({"answered": datetime.fromtimestamp(now or time.time(), timezone.utc).strftime("%Y-%m-%d"),
                     "answers": {k: v for k, v in answers.items() if v in DECLARED_ANSWERS}})
    data.update(extra or {})
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    owner = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and owner:                       # written with sudo: keep it the user's own file
        try:
            shutil.chown(path, owner)
            shutil.chown(os.path.dirname(path), owner)
        except (LookupError, OSError):
            pass
    return path


def assess_controls(probe=None, data=None, profile=None):
    """[(control, status, evidence)] with status PASS / PARTIAL / FAIL / UNKNOWN (not assessed)."""
    probe, data = probe or HostProbe(), data or load_controls()
    profile = load_risk_profile() if profile is None else profile
    answers = profile.get("answers", {})
    probe.answers = answers                       # checks that also weigh a declared answer (manual backups)
    out = []
    for ctl in data.get("controls", []):
        try:
            if ctl.get("check") == "declared":
                a = answers.get(ctl["id"])
                status, ev = (ctl["answers"][a], f"you answered '{a}' on {profile.get('answered', '?')}") if a in ctl.get("answers", {}) \
                    else ("UNKNOWN", "not answered yet: cybershield --risk-profile")
            else:
                status, ev = CONTROL_CHECKS[ctl["check"]](probe, ctl)
        except PermissionError:
            status, ev = "UNKNOWN", "needs root to read: sudo cybershield --controls"
        except (KeyError, OSError, ValueError) as e:
            status, ev = "UNKNOWN", f"could not be assessed ({e.__class__.__name__}: {e})"
        out.append((ctl, status, ev))
    return out


def posture(results):
    """(score 0-100 or None, assessed, total): weighted share of the risk reduction the assessed controls provide."""
    scored = [(c.get("weight", 1), CONTROL_CREDIT[s]) for c, s, _ in results if s in CONTROL_CREDIT]
    total = sum(w for w, _ in scored)
    return (round(100 * sum(w * k for w, k in scored) / total) if total else None), len(scored), len(results)


def controls_text(results, juris="EU", only=None):
    score, assessed, total = posture(results)
    out = ["CONTROL SELF-ASSESSMENT — this computer (educational self-check; not an audit, insurance or certification opinion)",
           f"Posture: {score if score is not None else '-'}% of the achievable risk reduction ({assessed} of {total} controls assessed; "
           "weighted by how much risk each control removes)", ""]
    shown = [r for r in results if not only or r[0]["id"].lower() == only.lower()]
    if only and not shown:
        return f"No control {only!r}. cybershield --controls lists them."
    for ctl, status, ev in shown:
        out.append(f"[{status:<7}] {ctl['id']:<15} {ctl['title']}   (weight {ctl.get('weight', 1)})")
        out.append(f"          Evidence: {ev}")
        if ctl["id"] == "CTL-ENCRYPTION" and status == "FAIL" and \
                any(c["id"] == "CTL-PRIVATEDATA" and s == "PASS" for c, s, _ in results):
            out.append("          Compensating control: personal data is kept in an encrypted volume (CTL-PRIVATEDATA). A lost or "
                       "stolen disk still exposes the system, program data and anything left outside it.")
        if only or status != "PASS":
            out.append(f"          Checked with: {ctl.get('evidence', '')}")
            out.append(f"          Why it matters: {ctl.get('why', '')}")
            if ctl.get("insurer"):
                out.append(f"          Insurers commonly ask for: {ctl['insurer']}")
            for fx in ctl.get("fix", []):
                out += [f"          To fix: {fx['title']}", f"            $ {fx['cmd']}"]
            labels = [label + ((" (IG1)" if "Group 1" in note else " (IG2/IG3)") if label.startswith("CIS") else "")
                      for label, _, note, _ in related_provisions(ctl.get("refs", []), juris)]
            out.append("          Frameworks: " + " | ".join(labels))
        if only:
            out += ["", "WHICH STANDARDS AND LAWS, WHY, AND HOW"] + cards_text(citation_cards("control", ctl, ctl.get("refs", []),
                                                                                             juris=juris), "  ") + ["  " + NOT_COMPLIANCE]
            out += ["", "QUESTIONS A RISK PROFESSIONAL ASKS ABOUT THIS CONTROL"] + qa_text(control_qa(ctl, status, ev))
        out.append("")
    weights = sum(c.get("weight", 1) for c, s, _ in results if s in CONTROL_CREDIT) or 1
    gaps = sorted(((100 * c.get("weight", 1) * (1 - CONTROL_CREDIT[s]) / weights, c) for c, s, _ in results if s in ("FAIL", "PARTIAL")),
                  key=lambda x: -x[0])
    if gaps and not only:
        out.append("PRIORITIES (largest risk reduction first; points the posture would gain)")
        out += [f"  {n}. {c['id']}: {c['title']} (+{gain:.0f})" for n, (gain, c) in enumerate(gaps, 1)]
        out.append("")
    unknown = [c["id"] for c, s, _ in results if s == "UNKNOWN"]
    if unknown and not only:
        out.append(f"Not assessed: {', '.join(unknown)} (see each line; answers you give: cybershield --risk-profile).")
    out.append("Framework mappings show what each control supports; they are not a statement of compliance. MIT License | no warranty.")
    return "\n".join(out)


def profile_questions(data=None):
    """[(answer key, title, question)]: the declared controls and the extra questions some checked controls ask."""
    data = data or load_controls()
    out = []
    for c in data.get("controls", []):
        if c.get("check") == "declared":
            out.append((c["id"], c["title"], c["question"]))
        elif c.get("manual_question"):
            out.append((c["id"] + "-MANUAL", c["title"] + " (by hand)", c["manual_question"]))
    return out
