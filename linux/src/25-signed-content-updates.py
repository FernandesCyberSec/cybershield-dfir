




# --------------------------------------------------------------------------- signed content updates (v4.24)

CONTENT_DIR = "/etc/cybershield"
CONTENT_KEY = "/etc/cybershield/content-signing.pub"
CONTENT_BACKUP_DIR = "/var/lib/cybershield-content-backup"
CONTENT_REPO = "FernandesCyberSec/cybershield-dfir"
CONTENT_NAMES = ("sigma_rules.json", "references.json", "learn.json", "glossary.json", "playbooks.json", "academy.json",
                 "cases.json", "controls.json", "explanations.json", "citations.json", "host.json", "content.json")
CONTENT_PACK_RE = re.compile(r"^cybershield-content-(\d{4}\.\d{2}\.\d{2}\.\d+)\.tar\.gz$")
CONTENT_MAX_BYTES = 8 * 1024 * 1024
REFERENCES_REVIEW_DAYS = 365
# Commands a playbook or lesson must never show: they would destroy data or run code fetched from the network.
DANGEROUS_COMMAND_RES = [re.compile(p) for p in (
    r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", r"base64\s+-d[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b",
    r"\brm\s+-[a-z]*r[a-z]*f?\s+/(\s|$|\*)", r"\bmkfs(\.\w+)?\b", r"\bdd\b[^;&|]*\bof=/dev/(sd|nvme|vd|hd|mmcblk)",
    r"\bchmod\s+(-R\s+)?0?777\s+/(\s|$)", r"/dev/tcp/", r"\bnc\b[^;&|]*\s-e\s", r":\(\)\s*\{\s*:\|:&\s*\}\s*;\s*:")]


def _version_tuple(v):
    try:
        return tuple(int(x) for x in str(v).split("."))
    except ValueError:
        return ()


def content_info(directory=CONTENT_DIR):
    """{'content_version', 'engine_min', ...} of the installed content (or of the repository's, when not installed)."""
    for p in (os.path.join(directory, "content.json"), os.path.join(os.path.dirname(HERE), "rules", "content.json")):
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            continue
    return {}


def key_fingerprint(pub_path=CONTENT_KEY):
    """SHA-256 of the DER public key: the value to compare out of band (and recorded in the vault)."""
    code, der, _ = _openssl(["pkey", "-pubin", "-in", pub_path, "-outform", "DER"])
    return hashlib.sha256(der).hexdigest() if code == 0 and der else ""


def verify_pack_signature(pack, sig, pub_path=CONTENT_KEY):
    if not os.path.isfile(pub_path):
        return False, (f"No content signing key installed ({pub_path}). Trust yours once with: "
                       "sudo cybershield --trust-content-key FILE.pub")
    code, out, err = _openssl(["pkeyutl", "-verify", "-pubin", "-inkey", pub_path, "-rawin", "-in", pack, "-sigfile", sig])
    ok = code == 0 and b"Signature Verified Successfully" in out
    return ok, ("signature valid (key " + key_fingerprint(pub_path)[:16] + ")" if ok
                else "SIGNATURE INVALID: the pack was not signed by the trusted key or was changed; nothing applied.")


def extract_pack(pack, dest):
    """Extracts only the expected regular files (no paths, links or devices) and checks them against the manifest."""
    if os.path.getsize(pack) > CONTENT_MAX_BYTES:
        return None, "Pack too large."
    allowed = set(CONTENT_NAMES) | {"manifest.json"}
    try:
        with tarfile.open(pack, "r:gz") as tf:
            for m in tf.getmembers():
                if m.name not in allowed or not m.isreg() or m.size > CONTENT_MAX_BYTES:
                    return None, f"Unexpected member in the pack: {m.name!r}; nothing applied."
                with open(os.path.join(dest, m.name), "wb") as f:
                    f.write(tf.extractfile(m).read())
        with open(os.path.join(dest, "manifest.json"), "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, ValueError, tarfile.TarError, KeyError) as e:
        return None, f"Unreadable pack: {e}"
    if set(manifest.get("files", {})) != set(CONTENT_NAMES):
        return None, "The manifest does not list exactly the content files; nothing applied."
    for name, digest in manifest["files"].items():
        if sha256_file(os.path.join(dest, name)) != digest:
            return None, f"{name} does not match the manifest; nothing applied."
    return manifest, ""


def validate_content(d):
    """Problems that would make the content unsafe or wrong on this engine (empty list = valid)."""
    problems = []
    try:
        rules = load_sigma_rules("linux", [os.path.join(d, "sigma_rules.json")])
        refs = load_references([os.path.join(d, "references.json")])
        academy = load_academy([os.path.join(d, "academy.json")])
        books = load_playbooks([os.path.join(d, "playbooks.json")])
        load_glossary([os.path.join(d, "glossary.json")])
        with open(os.path.join(d, "learn.json"), "r", encoding="utf-8") as f:
            cards = json.load(f)
    except (OSError, ValueError, KeyError, TypeError) as e:
        return [f"content files unreadable: {e}"]
    if not rules or any(not r.get("id") or not r.get("keyword_groups") or not r.get("logsource") for r in rules):
        problems.append("detection rules missing or incomplete")
    ref_ids = set(refs.get("refs", {})) if isinstance(refs.get("refs"), dict) else {r.get("id") for r in refs.get("refs", [])}
    for r in rules:
        missing = [x for x in r.get("refs", []) if x not in ref_ids]
        if missing:
            problems.append(f"{r.get('id')}: unknown references {missing}")
    by_id = {r["id"]: r for r in rules if r.get("id")}
    for rid, lesson in academy.get("lessons", {}).items():
        rule = by_id.get(rid)
        if not rule or not rule_matches(rule, lesson.get("sample", ""), rule.get("logsource")):
            problems.append(f"lesson {rid}: its sample line does not trigger the rule")
    commands = [(f"playbook {pid}", s.get("cmd", "")) for pid, b in books.get("playbooks", {}).items() for s in b.get("steps", [])]
    commands += [(f"lesson {rid}", w.get("cmd", "")) for rid, l in academy.get("lessons", {}).items() for w in l.get("walkthrough", [])]
    commands += [(f"card {rid}", s.get("cmd", "")) for rid, c in cards.items() if isinstance(c, dict) for s in c.get("steps", [])]
    for case in load_cases([os.path.join(d, "cases.json")]).get("cases", []):
        got = [x.get("id") for x in replay(case.get("logs", []), rules)]
        if got != case.get("expect"):
            problems.append(f"case {case.get('id')}: replay gives {got}, expected {case.get('expect')}")
        n_logs = len(case.get("logs", []))
        for step in case.get("analysis", []):
            if any(not isinstance(k, int) or not 1 <= k <= n_logs for k in step.get("evidence", [])):
                problems.append(f"case {case.get('id')}: step '{step.get('title')}' cites a line that does not exist")
    steps = [(f"playbook {pid}", st) for pid, b in books.get("playbooks", {}).items() for st in b.get("steps", [])]
    steps += [(f"card {rid}", st) for rid, c in cards.items() if isinstance(c, dict) for st in c.get("steps", [])]
    problems += control_problems(load_controls([os.path.join(d, "controls.json")]), refs, [r["id"] for r in rules])
    if os.path.exists(os.path.join(d, "explanations.json")):
        problems += explanation_problems(load_explanations([os.path.join(d, "explanations.json")]), {r["id"] for r in rules})
    if os.path.exists(os.path.join(d, "host.json")):
        problems += host_problems(load_host_checks([os.path.join(d, "host.json")]), refs.get("refs", {}))
    if os.path.exists(os.path.join(d, "citations.json")):
        problems += citation_problems(load_citations([os.path.join(d, "citations.json")]), refs.get("refs", {}))
    for rid, lesson in academy.get("lessons", {}).items():
        problems += [f"lesson {rid}: '{w.get('title')}' has a placeholder to edit by hand" for w in lesson.get("walkthrough", [])
                     if PLACEHOLDER_RE.search(w.get("cmd", ""))]
    for where, st in steps:
        problems += [f"{where}: '{st.get('title')}' {p}" for p in step_problems(st)]
        if st.get("without"):
            commands.append((where, st["without"]))
    for where, cmd in commands:
        if any(p.search(cmd) for p in DANGEROUS_COMMAND_RES):
            problems.append(f"{where}: dangerous command refused: {cmd[:80]}")
    return problems


def _load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def content_diff(old_dir, new_dir):
    """Human summary of what a pack changes, per kind of content."""
    def keyed(name, pick):
        return pick(_load_json(os.path.join(old_dir, name))), pick(_load_json(os.path.join(new_dir, name)))

    def rules_of(d):
        rs = d if isinstance(d, list) else d.get("rules", []) if isinstance(d, dict) else []
        return {r.get("id"): r for r in rs if isinstance(r, dict)}

    def refs_of(d):
        r = d.get("refs", {}) if isinstance(d, dict) else {}
        return r if isinstance(r, dict) else {x.get("id"): x for x in r}
    kinds = [("detection rules", "sigma_rules.json", rules_of), ("references", "references.json", refs_of),
             ("teaching cards", "learn.json", lambda d: {k: v for k, v in d.items() if not k.startswith("_")} if isinstance(d, dict) else {}),
             ("Academy lessons", "academy.json", lambda d: d.get("lessons", {}) if isinstance(d, dict) else {}),
             ("Academy modules", "academy.json", lambda d: {m["id"]: m for m in d.get("modules", [])} if isinstance(d, dict) else {}),
             ("playbooks", "playbooks.json", lambda d: d.get("playbooks", {}) if isinstance(d, dict) else {}),
             ("glossary terms", "glossary.json", lambda d: {t["term"]: t for t in d.get("terms", [])} if isinstance(d, dict) else {}),
             ("case studies", "cases.json", lambda d: {c["id"]: c for c in d.get("cases", [])} if isinstance(d, dict) else {}),
             ("explanations", "explanations.json",
              lambda d: {e["id"]: e for e in d.get("explanations", [])} if isinstance(d, dict) else {}),
             ("risk controls", "controls.json",
              lambda d: {c["id"]: c for c in d.get("controls", [])} if isinstance(d, dict) else {})]
    out = []
    for label, name, pick in kinds:
        old, new = keyed(name, pick)
        added = sorted(set(new) - set(old))
        removed = sorted(set(old) - set(new))
        changed = sorted(k for k in set(old) & set(new) if json.dumps(old[k], sort_keys=True) != json.dumps(new[k], sort_keys=True))
        if added or removed or changed:
            parts = [f"+{len(added)} new" + (f" ({', '.join(map(str, added[:6]))}{'...' if len(added) > 6 else ''})" if added else ""),
                     f"~{len(changed)} changed" + (f" ({', '.join(map(str, changed[:6]))}{'...' if len(changed) > 6 else ''})" if changed else ""),
                     f"-{len(removed)} removed" + (f" ({', '.join(map(str, removed[:6]))})" if removed else "")]
            out.append(f"  {label:<16} " + ", ".join(p for p in parts if not p.startswith(("+0", "~0", "-0"))))
        else:
            out.append(f"  {label:<16} no changes")
    return out


def _github_get(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": f"CyberShield-DFIR/{__version__}",
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(CONTENT_MAX_BYTES + 1)


def latest_pack_urls(repo=CONTENT_REPO, get=None):
    """(version, pack URL, signature URL) of the newest content pack among the repository's releases."""
    get = get or _github_get
    releases = json.loads(get(f"https://api.github.com/repos/{repo}/releases?per_page=30"))
    best = None
    for rel in releases:
        assets = {a.get("name"): a.get("browser_download_url") for a in rel.get("assets", [])}
        for name, url in assets.items():
            m = CONTENT_PACK_RE.match(name or "")
            if m and assets.get(name + ".sig") and (best is None or _version_tuple(m.group(1)) > _version_tuple(best[0])):
                best = (m.group(1), url, assets[name + ".sig"])
    return best


def update_content(cfg, source=None, apply=False, assume_yes=False, ask=input, out=print, get=None,
                   content_dir=CONTENT_DIR, backup_dir=CONTENT_BACKUP_DIR, pub_path=CONTENT_KEY):
    """Checks (and with apply=True installs) a signed content pack: download, signature, manifest, validation,
    summary of changes, approval, backup, install, vault record. Returns an exit code (0 ok / nothing to do)."""
    import tempfile
    get = get or _github_get
    current = content_info(content_dir).get("content_version", "0")
    with tempfile.TemporaryDirectory(prefix="cs-content-") as tmp:
        pack, sig = os.path.join(tmp, "pack.tar.gz"), os.path.join(tmp, "pack.tar.gz.sig")
        try:
            if source:
                shutil.copyfile(source, pack)
                shutil.copyfile(source + ".sig", sig)
                origin = source
            else:
                best = latest_pack_urls(get=get)
                if not best:
                    out("No signed content pack has been published yet.")
                    return 0
                origin = best[1]
                with open(pack, "wb") as f:
                    f.write(get(best[1]))
                with open(sig, "wb") as f:
                    f.write(get(best[2]))
        except (OSError, ValueError, urllib.error.URLError) as e:
            out(f"Could not get the content pack: {e}")
            return 1
        ok, msg = verify_pack_signature(pack, sig, pub_path)
        out(f"Pack: {origin}\nSignature: {msg}")
        if not ok:
            return 1
        newdir = os.path.join(tmp, "new")
        os.makedirs(newdir)
        manifest, err = extract_pack(pack, newdir)
        if err:
            out(err)
            return 1
        ver = manifest.get("content_version", "?")
        out(f"Content version: installed {current}, pack {ver} (needs engine {manifest.get('engine_min')}, this is {__version__})")
        if _version_tuple(manifest.get("engine_min", "0")) > _version_tuple(__version__):
            out("This pack needs a newer CyberShield: install the new version first; nothing applied.")
            return 1
        if _version_tuple(ver) <= _version_tuple(current):
            out("Already up to date: the pack is not newer than the installed content.")
            return 0
        problems = validate_content(newdir)
        if problems:
            out("Validation FAILED; nothing applied:\n  " + "\n  ".join(problems[:20]))
            return 1
        out("Validation: rules complete, references resolved, lesson samples trigger their rules, no dangerous commands.")
        out("Changes:\n" + "\n".join(content_diff(content_dir, newdir)))
        if not apply:
            out("\nTo apply it (you will be asked to confirm): sudo cybershield --update-content")
            return 0
        if os.geteuid() != 0:
            out("Applying needs root: sudo cybershield --update-content")
            return 1
        if not assume_yes and ask("Type APPLY to install this content (anything else cancels): ").strip().upper() != "APPLY":
            out("Cancelled; nothing changed.")
            return 0
        backup = os.path.join(backup_dir, f"{current}-{int(time.time())}")
        os.makedirs(backup, mode=0o700, exist_ok=True)
        for name in CONTENT_NAMES:
            src = os.path.join(content_dir, name)
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(backup, name))
        for name in CONTENT_NAMES:
            tmpdst = os.path.join(content_dir, name + ".new")
            shutil.copyfile(os.path.join(newdir, name), tmpdst)
            os.chmod(tmpdst, 0o644)
            os.replace(tmpdst, os.path.join(content_dir, name))
        append_tamper_evident_log(cfg, 0.0, "CONFIG", "-", f"Content pack {ver} applied (was {current}) by "
                                  f"{sanitize_field(_acting_user(), 40)}: SHA256:{sha256_file(pack)} key:{key_fingerprint(pub_path)[:16]} "
                                  f"backup:{backup}", queue=False)
        out(f"[OK] Content {ver} installed and recorded in the audit vault; the service reloads its rules within 30 s.\n"
            f"Undo: sudo cybershield --rollback-content")
        return 0


def rollback_content(cfg, content_dir=CONTENT_DIR, backup_dir=CONTENT_BACKUP_DIR, out=print):
    """Root: restores the content saved before the last update."""
    if os.geteuid() != 0:
        out("Rolling back needs root: sudo cybershield --rollback-content")
        return 1
    try:
        backups = sorted((d for d in os.listdir(backup_dir) if os.path.isdir(os.path.join(backup_dir, d))),
                         key=lambda d: int(d.rsplit("-", 1)[-1]))
    except (OSError, ValueError):
        backups = []
    if not backups:
        out("No earlier content saved.")
        return 1
    src = os.path.join(backup_dir, backups[-1])
    was = content_info(content_dir).get("content_version", "?")
    for name in CONTENT_NAMES:
        if os.path.isfile(os.path.join(src, name)):
            shutil.copyfile(os.path.join(src, name), os.path.join(content_dir, name + ".new"))
            os.chmod(os.path.join(content_dir, name + ".new"), 0o644)
            os.replace(os.path.join(content_dir, name + ".new"), os.path.join(content_dir, name))
    shutil.rmtree(src, ignore_errors=True)
    now = content_info(content_dir).get("content_version", "?")
    append_tamper_evident_log(cfg, 0.0, "CONFIG", "-", f"Content rolled back from {was} to {now} by {sanitize_field(_acting_user(), 40)}",
                              queue=False)
    out(f"[OK] Content rolled back from {was} to {now}; recorded in the audit vault.")
    return 0


def trust_content_key(cfg, pub_file, pub_path=CONTENT_KEY, out=print):
    """Root: installs the public key that content packs must be signed with, and records its fingerprint in the vault."""
    if os.geteuid() != 0:
        out("Trusting a key needs root: sudo cybershield --trust-content-key FILE.pub")
        return 1
    code, outp, _ = _openssl(["pkey", "-pubin", "-in", pub_file, "-noout", "-text"])
    if code != 0 or b"ED25519" not in outp.upper():
        out("Not an Ed25519 public key in PEM format (create one with: openssl genpkey -algorithm ed25519 ...).")
        return 1
    old = key_fingerprint(pub_path) if os.path.isfile(pub_path) else ""
    os.makedirs(os.path.dirname(pub_path), exist_ok=True)
    shutil.copyfile(pub_file, pub_path + ".new")
    os.chmod(pub_path + ".new", 0o644)
    os.replace(pub_path + ".new", pub_path)
    fp = key_fingerprint(pub_path)
    append_tamper_evident_log(cfg, 0.0, "CONFIG", "-", f"Content signing key trusted: SHA256:{fp}"
                              + (f" (replaces {old[:16]})" if old and old != fp else "") + f" by {sanitize_field(_acting_user(), 40)}",
                              queue=False)
    out(f"[OK] Content signing key trusted. Fingerprint (keep it to compare): SHA256:{fp}")
    return 0


def content_check(cfg, now=None, pub_path=CONTENT_KEY):
    """(status, check, detail) for --doctor: installed content, signing key against the vault, references' age."""
    name = "Content (rules, playbooks, Academy)"
    info = content_info()
    ver = info.get("content_version", "?")
    if not os.path.isfile(pub_path):
        return ("WARN", name, f"version {ver}; no signing key trusted yet, so updates cannot be verified "
                "(sudo cybershield --trust-content-key FILE.pub)")
    fp = key_fingerprint(pub_path)
    if os.geteuid() == 0:
        recorded = None
        try:
            with open(vault_paths(cfg)["log"], "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = re.search(r"Content signing key trusted: SHA256:([0-9a-f]{64})", line)
                    if m:
                        recorded = m.group(1)
        except OSError:
            pass
        if recorded and recorded != fp:
            return ("FAIL", name, f"{pub_path} is not the key recorded in the audit vault: replaced outside --trust-content-key")
    refs = load_references()
    age = ""
    try:
        days = ((now or time.time()) - datetime.strptime(refs.get("verified", ""), "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()) / 86400
        if days > REFERENCES_REVIEW_DAYS:
            return ("WARN", name, f"version {ver}; legal and standards references last verified {refs['verified']} "
                    f"({days:.0f} days ago): review them against the official sources")
        age = f", references verified {refs['verified']}"
    except ValueError:
        pass
    return ("OK", name, f"version {ver}, key {fp[:16]}{age}")
