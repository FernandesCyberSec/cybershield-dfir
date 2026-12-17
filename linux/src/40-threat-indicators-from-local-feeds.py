
# --------------------------------------------------------------------------- threat indicators from local feeds (v6.5)

# Indicators of compromise (IPs, domains, URLs, file hashes) from feeds the person places on this computer: plain lists
# (.txt) or STIX 2.1 bundles (.json) in /etc/cybershield/intel. Nothing is ever fetched or looked up online: an online
# lookup sends what this computer saw to someone else (GDPR art. 5(1)(c), data minimisation). Every line the service reads
# is checked against them; a match is written to intel.log and raises cs-lin-045 (ISO/IEC 27001:2022 A.5.7, threat
# intelligence; NIST CSF 2.0 ID.RA-02). `cybershield --intel off` switches the matching off; `--stix-export` gives the
# indicators this computer saw as STIX 2.1, to share them (NIST SP 800-150).
INTEL_DIR = "/etc/cybershield/intel"
INTEL_LOG = "/var/log/cybershield/intel.log"
INTEL_MAX = 1_000_000
INTEL_REPEAT_SEC = 600                    # the same indicator in the same log is reported once per 10 minutes
INTEL_RELOAD_SEC = 30
INTEL_HASH_RE = re.compile(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
INTEL_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b", re.I)
INTEL_URL_RE = re.compile(r"\bhttps?://[^\s\"'<>]{3,2000}", re.I)
STIX_EQ_RE = re.compile(r"\[\s*([a-z0-9-]+):([a-z0-9_.']+(?:\.'[^']+')?)\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]", re.I)
STIX_TLP = {"TLP:CLEAR": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
            "TLP:WHITE": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
            "TLP:GREEN": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
            "TLP:AMBER": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
            "TLP:RED": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"}


def indicator_kind(value):
    """'ipv4', 'ipv6', 'sha256', 'sha1', 'md5', 'url', 'domain', or None for anything else."""
    v = value.strip()
    try:
        return "ipv%d" % ipaddress.ip_address(v).version
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return "sha256"
    if re.fullmatch(r"[0-9a-fA-F]{40}", v):
        return "sha1"
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return "md5"
    if re.match(r"(?i)https?://\S+$", v):
        return "url"
    if INTEL_DOMAIN_RE.fullmatch(v) and not re.fullmatch(r"[\d.]+", v):
        return "domain"
    return None


def _stix_value(obj, path, value):
    """The indicator value of one STIX equality, or None for comparisons CyberShield does not use."""
    obj, path = obj.lower(), path.lower().replace('"', "'")
    if obj in ("ipv4-addr", "ipv6-addr", "domain-name", "url") and path == "value":
        return value
    if obj == "file" and path.startswith("hashes."):
        algo = path.split(".", 1)[1].strip("'").replace("-", "").lower()
        return value if algo in ("sha256", "sha1", "md5") else None
    return None


def load_indicators(path=INTEL_DIR, limit=INTEL_MAX):
    """({value: (kind, feed)}, notes) from the feeds in `path`. A STIX pattern counts only when it is made of equality
    comparisons joined by OR (the usual form of an indicator of compromise); anything else is skipped and counted."""
    found, notes, skipped = {}, [], 0
    try:
        names = sorted(n for n in os.listdir(path) if n.endswith((".txt", ".json")) and not n.startswith("."))
    except OSError:
        return {}, []
    for n in names:
        p, feed = os.path.join(path, n), os.path.splitext(n)[0][:60]
        values = []
        try:
            if n.endswith(".txt"):
                with open(p, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        v = line.split("#", 1)[0].split(",", 1)[0].strip()
                        if v:
                            values.append(v)
            else:
                with open(p, encoding="utf-8") as f:
                    data = json.load(f)
                for o in (data.get("objects", []) if isinstance(data, dict) else []):
                    if not isinstance(o, dict) or o.get("type") != "indicator" or o.get("revoked"):
                        continue
                    pat = str(o.get("pattern", ""))
                    if o.get("pattern_type", "stix") != "stix" or re.search(r"\bAND\b|\bFOLLOWEDBY\b|!=|\bMATCHES\b|\bLIKE\b", pat):
                        skipped += 1
                        continue
                    got = [_stix_value(a, b, c.replace("\\'", "'")) for a, b, c in STIX_EQ_RE.findall(pat)]
                    if not got or None in got:
                        skipped += 1
                        continue
                    values += got
        except (OSError, ValueError) as e:
            notes.append(f"{n}: not read ({e})")
            continue
        for v in values:
            kind = indicator_kind(v)
            key = v.strip().lower() if kind not in ("url",) else v.strip()
            if kind == "ipv6":
                key = str(ipaddress.ip_address(key))
            if kind and key not in found:
                found[key] = (kind, feed)
                if len(found) >= limit:
                    notes.append(f"stopped at {limit} indicators")
                    return found, notes
    if skipped:
        notes.append(f"{skipped} STIX pattern(s) skipped: only equality comparisons joined by OR are used")
    return found, notes


def indicators_in(line, indicators):
    """[(value, kind, feed)] of the indicators found in one line. A domain also matches its subdomains."""
    if not indicators or not line:
        return []
    hits, seen = [], set()

    def add(v):
        hit = indicators.get(v)
        if hit and v not in seen:
            seen.add(v)
            hits.append((v, hit[0], hit[1]))
    for m in IPV4_RE.findall(line) + IPV6_RE.findall(line):
        try:
            add(str(ipaddress.ip_address(m)))
        except ValueError:
            pass
    for m in INTEL_HASH_RE.findall(line):
        add(m.lower())
    for m in INTEL_DOMAIN_RE.findall(line):
        labels = m.lower().split(".")
        for i in range(len(labels) - 1):
            add(".".join(labels[i:]))
    for m in INTEL_URL_RE.findall(line):
        add(m.rstrip(".,;)]"))
    return hits


class IntelMatcher:
    """The service's side: every line it reads is checked; a match becomes a line in intel.log (cs-lin-045)."""

    def __init__(self, cfg, path=INTEL_DIR, log=INTEL_LOG, host=None, config=None):
        self.cfg, self.path, self.log = cfg, path, log
        self.config = config or (lambda: load_config())     # --intel off takes effect without restarting the service
        self.host = host or sanitize_field(os.uname().nodename, 64)
        self.indicators, self.stamp, self.last_check, self.recent = {}, None, -1e9, {}
        self.reload(force=True)

    def _stamp(self):
        try:
            return tuple(sorted((n, os.stat(os.path.join(self.path, n)).st_mtime_ns) for n in os.listdir(self.path)))
        except OSError:
            return None

    def reload(self, force=False):
        self.last_check = time.monotonic()
        try:
            on = bool(self.config().get("intel_enabled", True))
        except Exception:  # noqa: BLE001 - a config being rewritten: keep the current state
            on = self.cfg.get("intel_enabled", True)
        st = (self._stamp(), on)
        if force or st != self.stamp:
            self.stamp = st
            self.indicators = load_indicators(self.path)[0] if on else {}

    def check(self, source, line, now=None, clock=time.monotonic):
        if source == self.log:
            return []
        if clock() - self.last_check >= INTEL_RELOAD_SEC:   # before the empty check: a feed added later is picked up
            self.reload()
        if not self.indicators:
            return []
        out = []
        for value, kind, feed in indicators_in(line, self.indicators):
            t = now or time.time()
            if t - self.recent.get((value, source), -1e9) < INTEL_REPEAT_SEC:
                continue
            self.recent[(value, source)] = t
            if len(self.recent) > 20000:
                self.recent = {k: v for k, v in self.recent.items() if t - v < INTEL_REPEAT_SEC}
            out.append(f"{iso_utc()} {self.host} cybershield-intel: MATCH type={kind} value={sanitize_field(value, 200)} "
                       f"feed={sanitize_field(feed, 60)} source={source} line=\"{sanitize_field(line, 300)}\"")
        if out:
            try:
                _append_private(self.log, "\n".join(out) + "\n", 0o640)
            except OSError as e:
                warn(f"intel log: {e}")
        return out


def set_intel(cfg, on, config_path=None):
    """Root: switches indicator matching on or off in config.json and records it in the vault. Returns (ok, message)."""
    if os.geteuid() != 0:
        return False, "Switching the indicators needs root: sudo cybershield --intel on|off"
    path = config_path or CONFIG_FILE
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        st = os.stat(path)
    except FileNotFoundError:
        data, st = {}, None
    except (OSError, ValueError) as e:
        return False, f"Cannot read {path}: {e}"
    data["intel_enabled"] = bool(on)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    if st:
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, st.st_mode & 0o7777)
    else:
        os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    append_tamper_evident_log(cfg, 0.0, "CONFIG", "-", f"Threat indicator matching switched {'on' if on else 'off'} by "
                              f"{sanitize_field(_acting_user(), 64)}", queue=False)
    return True, f"Threat indicator matching {'on' if on else 'off'} (the service picks it up within {INTEL_RELOAD_SEC} s)."


def intel_status(cfg, path=INTEL_DIR):
    found, notes = load_indicators(path)
    kinds = {}
    for kind, feed in found.values():
        kinds[kind] = kinds.get(kind, 0) + 1
    on = cfg.get("intel_enabled", True)
    out = [f"THREAT INDICATORS (local feeds only, nothing looked up online): matching {'ON' if on else 'OFF'}; "
           f"{len(found)} indicator(s) in {path}" + (": " + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items())) if kinds else "")]
    out += [f"Note: {n}" for n in notes]
    if not found:
        out.append(f"Put feeds in {path}: one indicator per line in a .txt file (IP, domain, URL, MD5/SHA-1/SHA-256; '#' "
                   "starts a comment), or a STIX 2.1 bundle in a .json file. Sources you trust and may use, for example "
                   "your CERT's or an ISAC's lists (NIST SP 800-150).")
    out.append("Switch: sudo cybershield --intel off | on. Past days: sudo cybershield --intel-hunt --hours 168")
    return out


def intel_hunt(cfg, hours=24, now=None, runner=None, path=INTEL_DIR):
    """(lines): the indicators found in the timeline's sources over the last `hours` (a retro-hunt, after a feed changes)."""
    found, _ = load_indicators(path)
    if not found:
        return ["No indicators in " + path + ": nothing to hunt for."]
    rows, notes = unified_timeline(cfg, hours, now=now, runner=runner)
    hits = []
    for r in rows:
        for value, kind, feed in indicators_in(r["text"], found):
            hits.append((r["t"], value, kind, feed, r["source"], r["text"]))
    out = [f"INTEL HUNT over the last {hours:g} h: {len(found)} indicator(s), {len(rows)} timeline row(s), {len(hits)} match(es)"]
    out += [f"  {_utc_text(t)}  {kind:<6} {value}  [{feed}]  {src}: {text[:140]}" for t, value, kind, feed, src, text in hits[-200:]]
    return out + [f"Note: {n}" for n in notes]


def _stix_id(kind, value=None):
    import uuid
    return f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, 'cybershield:' + value) if value else uuid.uuid4()}"


def _stix_pattern(kind, value):
    v = value.replace("\\", "\\\\").replace("'", "\\'")
    return {"ipv4": f"[ipv4-addr:value = '{v}']", "ipv6": f"[ipv6-addr:value = '{v}']", "domain": f"[domain-name:value = '{v}']",
            "url": f"[url:value = '{v}']", "sha256": f"[file:hashes.'SHA-256' = '{v}']", "sha1": f"[file:hashes.'SHA-1' = '{v}']",
            "md5": f"[file:hashes.MD5 = '{v}']"}[kind]


def stix_export(cfg, path, hours=24 * 30, now=None, intel=INTEL_DIR):
    """Writes a STIX 2.1 bundle of the indicators this computer saw in its alerts (public IPs, domains, URLs, hashes), each
    with a sighting (first and last seen, count), marked with the configured TLP. Private addresses are left out. Returns
    (ok, message)."""
    now = now or time.time()
    since = now - hours * 3600
    seen = {}
    try:
        with open(vault_paths(cfg)["alerts"], encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    a = json.loads(line)
                except ValueError:
                    continue
                t = _iso_epoch(str(a.get("timestamp", "")).replace(" ", "T")) or 0
                if t < since:
                    continue
                text = " ".join(str(a.get(k, "")) for k in ("details", "line", "title"))
                vals = [(ip, indicator_kind(ip)) for ip in extract_iocs(text)["ips"] if blockable_ip(ip)]
                vals += [(h.lower(), indicator_kind(h)) for h in INTEL_HASH_RE.findall(text)]
                vals += [(u.rstrip(".,;)]"), "url") for u in INTEL_URL_RE.findall(text)]
                for v, kind in vals:
                    s = seen.setdefault(v, {"kind": kind, "first": t, "last": t, "count": 0, "rules": set()})
                    s["first"], s["last"] = min(s["first"], t), max(s["last"], t)
                    s["count"] += 1
                    s["rules"].add(f"{a.get('id', '?')} {a.get('title', '')}".strip())
    except OSError as e:
        return False, f"Alert queue not read ({e.strerror}): run with sudo."
    feeds, _ = load_indicators(intel)
    stamp = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")  # noqa: E731
    created = stamp(now)
    tlp = STIX_TLP.get(str(cfg.get("tlp", "TLP:AMBER")).upper(), STIX_TLP["TLP:AMBER"])
    ident = {"type": "identity", "spec_version": "2.1", "id": _stix_id("identity", "host:" + os.uname().nodename),
             "created": created, "modified": created, "name": "CyberShield DFIR sensor", "identity_class": "system"}
    objs = [ident]
    for v, s in sorted(seen.items(), key=lambda x: x[1]["first"]):
        if not s["kind"]:
            continue
        known = feeds.get(v.lower() if s["kind"] != "url" else v)
        ind = {"type": "indicator", "spec_version": "2.1", "id": _stix_id("indicator", s["kind"] + ":" + v),
               "created": created, "modified": created, "created_by_ref": ident["id"], "object_marking_refs": [tlp],
               "name": f"{v} seen by CyberShield DFIR",
               "description": "Seen in: " + "; ".join(sorted(s["rules"]))[:900]
               + (f". Also in the local feed '{known[1]}'." if known else ""),
               "indicator_types": ["malicious-activity" if known else "anomalous-activity"],
               "pattern": _stix_pattern(s["kind"], v), "pattern_type": "stix", "pattern_version": "2.1",
               "valid_from": stamp(s["first"])}
        sig = {"type": "sighting", "spec_version": "2.1", "id": _stix_id("sighting"), "created": created,
               "modified": created, "created_by_ref": ident["id"], "object_marking_refs": [tlp],
               "sighting_of_ref": ind["id"], "first_seen": stamp(s["first"]), "last_seen": stamp(s["last"]),
               "count": s["count"], "where_sighted_refs": [ident["id"]]}
        objs += [ind, sig]
    bundle = {"type": "bundle", "id": _stix_id("bundle"), "objects": objs}
    _write_private(path, json.dumps(bundle, indent=1, ensure_ascii=False) + "\n")
    n = (len(objs) - 1) // 2
    return True, (f"{n} indicator(s) with their sightings written to {path} (STIX 2.1, {cfg.get('tlp', 'TLP:AMBER')}; "
                  "private addresses left out). Check the marking before you share it.")
