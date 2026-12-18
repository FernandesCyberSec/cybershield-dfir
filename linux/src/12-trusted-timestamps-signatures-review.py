

# --------------------------------------------------------------------------- trusted timestamps, signatures, review (v4.19)

TS_RECORD_RE = re.compile(r"Report timestamped: (\S+) SHA256:([0-9a-f]{64}) TSA:(\S+) TIME:(\S+)")
REVIEW_RE = re.compile(r"Report reviewed: (\S+) SHA256:([0-9a-f]{64}) BY:(\S+) OUTCOME:(\S+)(?: NOTE:(.*?))?(?: \| PREV_HASH:|$)")
REVIEW_OUTCOMES = ("agreed", "agreed-with-comments", "disagreed")


def _openssl(args, data=None, timeout=60):
    """Runs openssl; returns (returncode, stdout bytes, stderr text)."""
    exe = shutil.which("openssl")
    if not exe:
        return 127, b"", "openssl is not installed (sudo apt install openssl)"
    try:
        r = subprocess.run([exe] + args, input=data, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        return 1, b"", str(e)
    return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace")


SYSTEM_CA_BUNDLES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt")


def own_like(side, ref):
    """When root writes a file next to a report (timestamp, signature, data, supplement), it gets the report's owner
    and group and no more permissions than the report (at least owner read/write): the examiner must be able to read it."""
    if os.geteuid() != 0:
        return
    try:
        st = os.stat(ref if os.path.exists(ref) else os.path.dirname(ref))
        os.chown(side, st.st_uid, st.st_gid)
        os.chmod(side, (st.st_mode & 0o640) | 0o600 if os.path.isfile(ref) else 0o600)
    except OSError:
        pass


def tsa_query(path):
    """RFC 3161 TimeStampReq (DER) for the file's SHA-256, asking the TSA to include its certificate."""
    code, out, err = _openssl(["ts", "-query", "-data", path, "-sha256", "-cert"])
    if code != 0 or not out:
        raise RuntimeError(f"could not build the timestamp query: {err.strip() or code}")
    return out


def tsa_post(url, query, timeout=20):
    """Sends a TimeStampReq to a TSA over HTTP(S) and returns the TimeStampResp (DER). Only the digest leaves the host."""
    import urllib.request
    req = urllib.request.Request(url, data=query, method="POST",
                                 headers={"Content-Type": "application/timestamp-query",
                                          "User-Agent": f"CyberShield-DFIR/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"TSA answered HTTP {resp.status}")
        return resp.read()


def tsa_signer(tsr_path):
    """Subject (CN) of the certificate that signed a timestamp token: the one in the token that issued no other.
    Many TSAs (DigiCert, for one) leave the optional TSA name field empty."""
    code, token, _ = _openssl(["ts", "-reply", "-in", tsr_path, "-token_out"])
    if code != 0 or not token:
        return ""
    code, out, _ = _openssl(["pkcs7", "-inform", "DER", "-print_certs", "-noout"], data=token)
    if code != 0:
        return ""
    certs = re.findall(r"subject=\s*(.+)\n\s*issuer=\s*(.+)", out.decode("utf-8", "replace"))
    issuers = {i.strip() for _, i in certs}
    leaf = next((sub.strip() for sub, _ in certs if sub.strip() not in issuers), certs[0][0].strip() if certs else "")
    cn = re.search(r"CN\s*=\s*([^,/]+)", leaf)
    return cn.group(1).strip() if cn else leaf


def tsa_reply_info(tsr_path):
    """What a timestamp token says: status, hash algorithm, imprint (hex), time, serial, TSA and policy."""
    code, out, err = _openssl(["ts", "-reply", "-in", tsr_path, "-text"])
    if code != 0:
        return {"error": err.strip() or f"openssl exit {code}"}
    text = out.decode("utf-8", "replace")
    info = {"status": "", "description": "", "failure": "", "algorithm": "", "imprint": "", "time": "", "serial": "",
            "tsa": "", "policy": ""}
    collecting = False
    for line in text.splitlines():
        s = line.strip()
        if collecting:
            m = re.match(r"^[0-9a-f]{4} - ((?:[0-9a-f]{2}[ -]){1,16})", s)
            if m:
                info["imprint"] += re.sub(r"[ -]", "", m.group(1))
                continue
            collecting = False
        for key, label in (("status", "Status:"), ("description", "Status description:"), ("failure", "Failure info:"),
                           ("algorithm", "Hash Algorithm:"), ("time", "Time stamp:"),
                           ("serial", "Serial number:"), ("tsa", "TSA:"), ("policy", "Policy OID:")):
            if s.startswith(label):
                info[key] = s[len(label):].strip()
        if s.startswith("Message data:"):
            collecting = True
    if info["status"].startswith("Granted") and info["tsa"] in ("", "unspecified"):
        signer = tsa_signer(tsr_path)
        info["tsa"] = f"signed by {signer}" if signer else ""
    return info


def tsa_urls(cfg):
    """The configured timestamp authorities, in order: 'tsa_url' may hold several, separated by spaces or commas."""
    return [u for u in re.split(r"[\s,]+", str((cfg or {}).get("tsa_url") or "")) if u.startswith(("https://", "http://"))]


def seal_acquisition(master, cfg, case_id, ntp="unknown", post=None):
    """Right after the last exhibit is taken, before any report: the acquisition manifest (one SHA-256 per exhibit) gets
    an RFC 3161 token from an independent timestamp authority (only its SHA-256 leaves the computer), and, as root, its
    digest goes into the HMAC-chained vault with the state of the clock. The host clock alone proves nothing to a third
    party (RFC 3227 §2.1 asks to note its offset from UTC; ISO/IEC 27037:2012 §5.4 asks that each step be recorded).
    Returns the messages for the report."""
    man = os.path.join(master, "ACQUISITION.sha256")
    if not os.path.isfile(man):
        return []
    digest = sha256_file(man)
    with open(man, encoding="utf-8") as f:
        n = sum(1 for line in f if line.strip())
    notes, host = [], "none"
    if tsa_urls(cfg):
        ok, msg = timestamp_report(man, cfg, post=post, record=False)
        notes.append(msg)
        if ok:
            host = sanitize_field(msg.split(" timestamped by ")[-1].split(" ")[0], 80)
    else:
        notes.append("No timestamp authority configured: the exhibits' times come from this computer's clock only "
                     "(reinstall with --tsa URL; only a SHA-256 is sent).")
    if os.geteuid() == 0:
        append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Acquisition sealed: {sanitize_field(case_id, 80)} "
                                  f"SHA256:{digest} EXHIBITS:{n} CLOCK_NTP:{ntp} TSA:{host}", queue=False)
        notes.append(f"Acquisition manifest ({n} exhibits, SHA-256 {digest}) sealed in the vault.")
    else:
        notes.append("Acquisition manifest not yet in the vault: it is sealed with the report (the vault key is root-only).")
    return notes


def timestamp_report(path, cfg, post=None, record=True):
    """Gets an RFC 3161 timestamp for a report from the configured TSA ('tsa_url'), saves it as <report>.tsr and,
    as root, records it in the vault. The token proves to a third party that these exact bytes existed at that time,
    which the host's own clock cannot. Returns (ok, message)."""
    urls = tsa_urls(cfg)
    if len(urls) > 1:                                    # a second authority when the first is down (eIDAS practice)
        tried = []
        for u in urls:
            ok, msg = timestamp_report(path, dict(cfg, tsa_url=u), post=post, record=record)
            if ok:
                return ok, msg + (f" ({'; '.join(tried)})" if tried else "")
            tried.append(f"{re.sub(r'^https?://', '', u).split('/')[0]} failed")
        return False, msg
    url = urls[0] if urls else ""
    if not url:
        return False, ("No timestamp authority configured. Reinstall with --tsa URL (for example "
                       "--tsa https://freetsa.org/tsr); only the report's SHA-256 is sent.")
    if not os.path.isfile(path):
        return False, f"Report not found: {path}"
    digest, name = sha256_file(path), os.path.basename(path)
    try:
        reply = (post or tsa_post)(url, tsa_query(path))
    except Exception as e:  # noqa: BLE001 - offline, DNS, TLS, HTTP: the report stays valid, the token can be asked later
        return False, f"Timestamp not obtained from {url}: {e}. Later: cybershield --timestamp-report '{path}'"
    tsr = path + ".tsr"
    tmp = tsr + ".part"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(reply)
    info = tsa_reply_info(tmp)
    if info.get("error") or not info["status"].startswith("Granted"):
        os.unlink(tmp)                                   # a refusal is not a token: never leave it as .tsr
        why = info.get("error") or " ".join(x for x in (info["status"], info["description"], info["failure"]) if x) or "no status"
        return False, (f"The TSA {url} did not grant a timestamp: {why}. The report is unchanged; try later or another TSA "
                       f"(cybershield --timestamp-report '{path}').")
    if info["imprint"].lower() != digest or "sha256" not in info["algorithm"].lower():
        os.unlink(tmp)
        return False, f"[MISMATCH] The token from {url} does not cover this report's SHA-256; it was not kept."
    os.replace(tmp, tsr)
    own_like(tsr, path)
    host = re.sub(r"^https?://", "", url).split("/")[0]
    if record and os.geteuid() == 0:
        append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Report timestamped: {sanitize_field(name, 90).replace(' ', '_')} "
                                  f"SHA256:{digest} TSA:{host} TIME:{info['time'].replace(' ', '_')}", queue=False)
    return True, f"{name} timestamped by {host} at {info['time']} (RFC 3161 token: {os.path.basename(tsr)})."


def verify_timestamp(path, cfg):
    """(ok, lines) for <report>.tsr: the imprint must be this file's SHA-256; with 'tsa_ca_file' the signature and
    chain are verified too (openssl ts -verify)."""
    tsr = path + ".tsr"
    if not os.path.isfile(tsr):
        return None, ["Trusted timestamp: absent (cybershield --timestamp-report FILE, with a TSA configured)."]
    info = tsa_reply_info(tsr)
    if info.get("error"):
        return False, [f"Trusted timestamp: unreadable ({info['error']})."]
    ok = info["imprint"].lower() == sha256_file(path) and info["status"].startswith("Granted")
    lines = [f"Trusted timestamp: {'OK, covers this file' if ok else 'MISMATCH, does not cover this file'} | "
             f"time {info['time']} | {info['tsa'] or 'TSA name not in token'} | serial {info['serial']}"]
    ca = str((cfg or {}).get("tsa_ca_file") or "").strip()
    if ok and ca:
        args = ["ts", "-verify", "-data", path, "-in", tsr, "-CAfile", ca]
        untrusted = str((cfg or {}).get("tsa_cert_file") or "").strip()
        if untrusted:
            args += ["-untrusted", untrusted]
        code, out, err = _openssl(args)
        good = code == 0 and b"Verification: OK" in out
        ok = ok and good
        lines.append(f"Timestamp signature and chain ({os.path.basename(ca)}): {'OK' if good else 'FAILED: ' + err.strip()[:200]}")
    elif ok:
        system = next((c for c in SYSTEM_CA_BUNDLES if os.path.isfile(c)), "")
        code, out, _ = _openssl(["ts", "-verify", "-data", path, "-in", tsr, "-CAfile", system]) if system else (1, b"", b"")
        if code == 0 and b"Verification: OK" in out:          # commercial TSAs (DigiCert, Sectigo...) chain to a system root
            lines.append(f"Timestamp signature and chain (system trust store {system}): OK")
        else:
            lines.append("Timestamp signature: not checked (its CA is not in the system trust store: reinstall with "
                         f"--tsa-ca FILE); manual check: openssl ts -verify -data '{path}' -in '{tsr}' -CAfile cacert.pem")
    return ok, lines


def sign_report(path, cert, key, cfg=None):
    """Detached CMS/PKCS#7 signature (RFC 5652) of a report with the examiner's certificate: <report>.p7s.
    The key never leaves this host; openssl asks for its passphrase if it has one."""
    for p, what in ((path, "Report"), (cert, "Certificate"), (key, "Private key")):
        if not p or not os.path.isfile(p):
            return False, f"{what} not found: {p}"
    out = path + ".p7s"
    code, _, err = _openssl(["cms", "-sign", "-binary", "-md", "sha256", "-in", path, "-signer", cert, "-inkey", key,
                             "-outform", "DER", "-out", out], timeout=300)
    if code != 0:
        return False, f"Signing failed: {err.strip()[:300]}"
    os.chmod(out, 0o600)
    own_like(out, path)
    subject = certificate_subject(cert)
    if os.geteuid() == 0 and cfg is not None:
        append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Report signed: {sanitize_field(os.path.basename(path), 90).replace(' ', '_')} "
                                  f"SHA256:{sha256_file(path)} SIGNER:{sanitize_field(subject, 120).replace(' ', '_')}", queue=False)
    return True, f"{os.path.basename(path)} signed by {subject} ({os.path.basename(out)}, detached CMS, SHA-256)."


def certificate_subject(cert, der=False):
    args = ["x509", "-noout", "-subject", "-nameopt", "oneline", "-in", cert] + (["-inform", "DER"] if der else [])
    code, out, _ = _openssl(args)
    return out.decode("utf-8", "replace").strip().removeprefix("subject=").strip() if code == 0 else "unknown signer"


def verify_signature(path, cfg):
    """(ok, lines) for <report>.p7s: the signature must match the file; with 'sign_ca_file' the signer's chain too."""
    p7s = path + ".p7s"
    if not os.path.isfile(p7s):
        return None, ["Digital signature: absent (cybershield --sign-report FILE --cert CERT --key KEY)."]
    ca = str((cfg or {}).get("sign_ca_file") or "").strip()
    args = ["cms", "-verify", "-binary", "-inform", "DER", "-in", p7s, "-content", path, "-out", os.devnull]
    args += ["-CAfile", ca] if ca else ["-noverify"]
    code, _, err = _openssl(args)
    code2, certs, _ = _openssl(["pkcs7", "-inform", "DER", "-in", p7s, "-print_certs", "-noout"])
    signer = next((l.strip().removeprefix("subject=").strip() for l in certs.decode("utf-8", "replace").splitlines()
                   if l.strip().startswith("subject=")), "unknown signer") if code2 == 0 else "unknown signer"
    ok = code == 0
    lines = [f"Digital signature: {'OK, matches this file' if ok else 'INVALID: ' + err.strip()[:200]} | signer {signer}"]
    if ok and not ca:
        lines.append("Signer certificate: not checked against a CA (set sign_ca_file); compare the signer with the examiner.")
    return ok, lines


def review_report(path, cfg, outcome, note="", reviewer=None):
    """Root: records a peer review of a report in the vault (who, which exact file, outcome, note). Returns (ok, msg)."""
    if outcome not in REVIEW_OUTCOMES:
        return False, f"Outcome must be one of: {', '.join(REVIEW_OUTCOMES)}"
    if os.geteuid() != 0:
        return False, f"Recording a review needs root: sudo cybershield --review-report '{path}' --outcome {outcome}"
    if not os.path.isfile(path):
        return False, f"Report not found: {path}"
    reviewer = reviewer or _acting_user()
    model = load_report_model(path)
    examiner = (model or {}).get("examiner", "")
    note = sanitize_field(note, 300)                     # no "|" or newlines: they would forge vault fields
    append_tamper_evident_log(cfg, 0.0, "SEALED", "-", f"Report reviewed: {sanitize_field(os.path.basename(path), 90).replace(' ', '_')} "
                              f"SHA256:{sha256_file(path)} BY:{sanitize_field(reviewer, 64).replace(' ', '_')} OUTCOME:{outcome}"
                              + (f" NOTE:{note}" if note else ""), queue=False)
    warn = (" Note: the reviewer is the examiner, so this is a self-check, not an independent peer review."
            if examiner and reviewer == examiner else "")
    return True, f"Review of {os.path.basename(path)} recorded ({outcome}, by {reviewer}).{warn}"


def report_records(cfg, name=None):
    """Seals, timestamps, signatures and reviews recorded in the vault, per report file name."""
    out = {}
    try:
        with open(vault_paths(cfg)["log"], "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                for kind, rx in (("sealed", REPORT_SEAL_RE), ("timestamped", TS_RECORD_RE), ("reviewed", REVIEW_RE)):
                    m = rx.search(line)
                    if m:
                        out.setdefault(m.group(1), {}).setdefault(kind, []).append(m.groups()[1:])
                m = re.search(r"Report signed: (\S+) SHA256:([0-9a-f]{64}) SIGNER:(\S+)", line)
                if m:
                    out.setdefault(m.group(1), {}).setdefault("signed", []).append(m.groups()[1:])
    except OSError:
        return None
    return out.get(name.replace(" ", "_"), {}) if name else out


def save_report_model(model, path):
    """Machine-readable copy of what the report states (<report>.json): the base for a supplementary report."""
    data = {k: v for k, v in model.items() if k != "t"}
    _write_private(path + ".json", json.dumps(data, indent=1, ensure_ascii=False, default=str) + "\n")


def load_report_model(path):
    try:
        with open(path + ".json", "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


REPORTS_DIR = "SOC-Reports"
LEGACY_REPORTS_DIRS = ("Relatorios-SOC",)          # folder name used up to v4.18; still listed


def report_dirs(cfg):
    base = evidence_base(cfg)
    return [os.path.join(base, d) for d in (REPORTS_DIR,) + LEGACY_REPORTS_DIRS if os.path.isdir(os.path.join(base, d))]


def case_export(model, report_path):
    """CASE/UCO (JSON-LD) description of the acquisition: who, with which tool, when, which exhibits with which digests,
    and the report itself. CASE (Cyber-investigation Analysis Standard Expression) is the open exchange format of
    digital-forensic data, built on the Unified Cyber Ontology."""
    import uuid
    kb = lambda kind: f"kb:{kind}-{uuid.uuid4()}"                                  # noqa: E731
    dt = lambda v: {"@type": "xsd:dateTime", "@value": v}                         # noqa: E731

    def hashes(row):
        return [{"@id": kb("hash"), "@type": "uco-types:Hash",
                 "uco-types:hashMethod": {"@type": "uco-vocabulary:HashNameVocab", "@value": name},
                 "uco-types:hashValue": {"@type": "xsd:hexBinary", "@value": row[key]}}
                for key, name in (("sha256", "SHA256"), ("sha1", "SHA1"), ("md5", "MD5")) if row.get(key)]

    def file_obj(name, size, row):
        return {"@id": kb("file"), "@type": "uco-observable:File",
                "uco-core:hasFacet": [{"@id": kb("file-facet"), "@type": "uco-observable:FileFacet",
                                       "uco-observable:fileName": name, "uco-observable:sizeInBytes": size},
                                      {"@id": kb("content-data-facet"), "@type": "uco-observable:ContentDataFacet",
                                       "uco-observable:hash": hashes(row)}]}
    person = {"@id": kb("person"), "@type": "uco-identity:Person", "uco-core:name": model.get("examiner", "")}
    tool = {"@id": kb("tool"), "@type": "uco-tool:ConfiguredTool", "uco-core:name": "CyberShield DFIR",
            "uco-tool:toolType": "Acquisition", "uco-tool:version": __version__}
    graph, provenance = [person, tool], []
    for row in model.get("acquisition", []):
        f = file_obj(row["file"], row["bytes"], row)
        prov = {"@id": kb("provenance-record"), "@type": "case-investigation:ProvenanceRecord",
                "case-investigation:exhibitNumber": row.get("exhibit", ""), "uco-core:description": row.get("description", ""),
                "uco-core:object": [{"@id": f["@id"]}]}
        graph += [f, prov]
        provenance.append({"@id": prov["@id"]})
    action = {"@id": kb("investigative-action"), "@type": "case-investigation:InvestigativeAction",
              "uco-core:name": f"live acquisition ({model.get('kind', '')})",
              "uco-action:startTime": dt(model.get("t_start", "")), "uco-action:endTime": dt(model.get("t_end", "")),
              "uco-action:performer": {"@id": person["@id"]}, "uco-action:instrument": {"@id": tool["@id"]},
              "uco-action:result": provenance}
    rep = file_obj(os.path.basename(report_path), os.path.getsize(report_path), {"sha256": sha256_file(report_path)})
    rep_prov = {"@id": kb("provenance-record"), "@type": "case-investigation:ProvenanceRecord",
                "uco-core:description": f"Report {model.get('report_id', '')} ({model.get('version', '')})",
                "uco-core:object": [{"@id": rep["@id"]}]}
    inv = {"@id": kb("investigation"), "@type": "case-investigation:Investigation", "uco-core:name": model.get("case_id", ""),
           "uco-core:description": model.get("title", ""),
           "uco-core:object": [{"@id": action["@id"]}, {"@id": rep_prov["@id"]}] + provenance}
    graph += [action, rep, rep_prov, inv]
    return {"@context": {"kb": "http://example.org/kb/",
                         "case-investigation": "https://ontology.caseontology.org/case/investigation/",
                         "uco-action": "https://ontology.unifiedcyberontology.org/uco/action/",
                         "uco-core": "https://ontology.unifiedcyberontology.org/uco/core/",
                         "uco-identity": "https://ontology.unifiedcyberontology.org/uco/identity/",
                         "uco-observable": "https://ontology.unifiedcyberontology.org/uco/observable/",
                         "uco-tool": "https://ontology.unifiedcyberontology.org/uco/tool/",
                         "uco-types": "https://ontology.unifiedcyberontology.org/uco/types/",
                         "uco-vocabulary": "https://ontology.unifiedcyberontology.org/uco/vocabulary/",
                         "xsd": "http://www.w3.org/2001/XMLSchema#"},
            "@graph": graph}


def finish_report(model, path, cfg):
    """After the PDF exists: sidecar digest, model copy, CASE/UCO export, vault seal (root) and trusted timestamp
    (if a TSA is configured). Returns the list of messages for the user."""
    write_report_digest(path)
    save_report_model(model, path)
    _write_private(path + ".case.jsonld", json.dumps(case_export(model, path), indent=1, ensure_ascii=False) + "\n")
    for side in (path + ".sha256", path + ".json", path + ".case.jsonld"):
        own_like(side, path)
    notes = []
    if os.geteuid() == 0:
        notes.append(seal_report(path, cfg)[1])
    if tsa_urls(cfg):
        notes.append(timestamp_report(path, cfg)[1])
    return notes


def supplementary_report(path, cfg, reason):
    """A new report (…-S1, -S2…) that adds to an existing one without changing it: it names the original and its
    SHA-256, gives the reason, and lists the reviews recorded in the vault. Returns (ok, message)."""
    reason = sanitize_field(reason, 600).strip()
    if not reason:
        return False, "Give the reason for the supplementary report: --reason 'text'"
    model = load_report_model(path)
    if not model:
        return False, f"No data file for this report ({os.path.basename(path)}.json); only reports from v4.19 on can be supplemented."
    base, n = os.path.splitext(path)[0], 1
    root = re.sub(r"-S\d+$", "", base)
    ext = ".pdf" if _has_reportlab() else ".txt"          # without python3-reportlab the report is plain text
    while any(os.path.exists(f"{root}-S{n}{e}") for e in (".pdf", ".txt")):
        n += 1
    new = f"{root}-S{n}{ext}"
    t = REPORT_TEXT["EN"]
    records = report_records(cfg, os.path.basename(path)) or {}
    reviews = [f"{by}: {outcome}" + (f" — {note}" if note else "") for _, by, outcome, note in records.get("reviewed", [])]
    model = dict(model, t=t)
    model["report_id"] = os.path.splitext(os.path.basename(new))[0]
    model["version"] = t["version_supplement"].format(n=n + 1, original=os.path.splitext(os.path.basename(path))[0])
    model["generated"] = iso_utc()
    model["supplement"] = [(t["k_supplements"], f"{os.path.basename(path)}\nSHA-256 {sha256_file(path)}"),
                           (t["k_reason"], reason), (t["k_date"], model["generated"]),
                           (t["k_reviews"], "\n".join(reviews) or t["reviews_none"]),
                           (t["k_original_status"], t["original_unchanged"])]
    model["doc_control"] = [(k, model["version"] if k == t["k_version"] else model["generated"] if k == t["k_date"] else
                             model["report_id"] if k == t["k_report"] else v) for k, v in model["doc_control"]]
    model["timeline"] = list(model["timeline"]) + [[model["generated"], t["t_supplement"].format(original=os.path.basename(path))]]
    model["integrity"] = report_integrity_steps(new)
    (render_report_pdf if _has_reportlab() else render_report_text)(model, new)
    own_like(new, path)                                  # the supplement belongs to the original's owner
    notes = finish_report(model, new, cfg)
    return True, f"Supplementary report written: {new} (the original is unchanged).\n" + "\n".join(notes)


def _has_reportlab():
    import importlib.util
    return importlib.util.find_spec("reportlab") is not None


def reports_overview(cfg, limit=30):
    """The reports in the evidence folder with what protects each one: sidecar, vault seal, RFC 3161 timestamp,
    signature, reviews, supplements. Read-only."""
    rows = []
    for d in report_dirs(cfg):
        for name in os.listdir(d):
            if name.endswith((".pdf", ".txt")) and not name.endswith((".sha256",)):
                rows.append(os.path.join(d, name))
    rows.sort(key=lambda p: os.path.getmtime(p), reverse=True)
    if not rows:
        return f"No reports yet in {os.path.join(evidence_base(cfg), REPORTS_DIR)}."
    records = report_records(cfg)
    out = [f"Reports in {evidence_base(cfg)} (newest first). Legend: digest = matches its .sha256 | sealed = in the "
           "audit vault | tsa = RFC 3161 token | signed = .p7s | reviews = recorded peer reviews",
           ""]
    for p in rows[:limit]:
        name = os.path.basename(p)
        digest = sha256_file(p)
        side = p + ".sha256"
        side_ok = os.path.isfile(side) and open(side, encoding="utf-8").read().split()[:1] == [digest]
        rec = (records or {}).get(name.replace(" ", "_"), {})
        sealed = any(d == digest for (d,) in rec.get("sealed", [])) if records is not None else None
        tsa = os.path.isfile(p + ".tsr")
        signed = os.path.isfile(p + ".p7s")
        reviews = len(rec.get("reviewed", []))
        flag = lambda v: "?" if v is None else ("yes" if v else "no")             # noqa: E731
        out.append(f"  {name}\n    digest {flag(side_ok)} | sealed {flag(sealed)} | tsa {flag(tsa)} | signed {flag(signed)} | "
                   f"reviews {reviews if records is not None else '?'}")
    if records is None:
        out += ["", "Vault not readable as this user: run with sudo to see seals and reviews."]
    return "\n".join(out)


REPORT_GUIDE = (  # section -> what it holds, why (reference ids), how to check it yourself
    ("Summary page", "Case, examined system, rule, score, collection window, clock, examiner, vault status, key fact and "
     "conclusion, then how to verify the file.", ("SWGDE-18-Q-002",),
     "Read it first: everything after it is the detail that supports it."),
    ("A. Request, scope and legal basis", "Who asked, when, why, what was in scope and under which authority.",
     ("ISO27037-5.3.5", "RFC3227-2.4"), "Without a lawful basis the rest is worthless: confirm it before collecting."),
    ("B. System examined", "Host, OS, kernel, machine-id, hardware, serial, addresses, time zone, NTP and boot time.",
     ("ISO27037-5.4.2",), "Compare the machine-id and serial with the device you think you examined."),
    ("C. Tool and method", "Tool version with the SHA-256 of its engine and rules, the method mapped to its provisions, "
     "the exact commands, most volatile first, the impact of live acquisition, and every deviation from procedure (a step "
     "skipped, a program missing, a tool that failed its check).",
     ("ACPO-P3", "ISO27041", "ISO27037-6.8", "RFC3227-2.1", "SP80086-5.2.1"),
     "Another examiner with the same tool version must be able to repeat it: sha256sum $(which cybershield) and compare. "
     "Read the deviations: each one limits what the report can show."),
    ("D. Exhibits and acquisition log", "Each exhibit (EX-01...): what it is, where it came from, when it was taken (start "
     "and end for a capture), with which tool and that tool's SHA-256, by whom, its size and digests, and where it is kept; "
     "the order of collection by step; also in ACQUISITION.log and ACQUISITION.sha256 in the evidence folder. "
     "volatile_tool_check.txt says whether each program matched its package.",
     ("ISO27037-5.4.3", "ISO27037-5.4.4", "SP80086-3.1.2", "CSF-RS.AN-07"),
     "sudo cybershield --custody <case folder> (every exhibit checked now), or: cd <evidence>/01_IMMUTABLE_MASTER && "
     "sha256sum -c ACQUISITION.sha256"),
    ("E. Observed facts", "The log line verbatim and excerpts of each exhibit: facts only, no opinions.",
     ("ISO27042-6.4",), "Each excerpt names its exhibit: open the full file and check it says the same."),
    ("F. Interpretation, alternatives and limitations", "What the facts are consistent with, the explanations to rule "
     "out, recommended actions not performed, limits, and the related legal and control provisions.",
     ("ISO27042-8.3", "NIS2-23-3"), "An interpretation that lists no alternatives is weaker: look for them."),
    ("G. Timeline (UTC)", "Alert, each acquisition, sealing, report and vault seal, in UTC with milliseconds.",
     ("ISO27001-A.8.17",), "Check section B: if NTP was not synchronised, every time here inherits that error."),
    ("H. Chain of custody", "Who held the evidence, when, why and with which integrity check; rows to fill in by hand. "
     "Movements made with CyberShield are also in the case's CUSTODY.log: who, when, from where, to where, why, and "
     "whether every file matched on arrival.",
     ("ISO27037-6.1", "SP80086-3.1.2", "RFC3227-4.1"),
     "Every transfer must add a row: sudo cybershield --custody-transfer CASE --to DIR --purpose TEXT records it; "
     "sudo cybershield --custody CASE shows them all."),
    ("I. Report integrity", "How to verify this file: .sha256, vault seal, RFC 3161 token (.tsr), signature (.p7s).",
     ("CSF-RS.AN-06",), "cybershield --verify-report FILE (with sudo to compare with the vault)."),
    ("J. Glossary and data protection", "Terms, and the personal data the report holds with its legal basis.",
     ("GDPR-5-1-f", "RFC3227-2.3"), "Share the report only with those who need it (TLP)."),
    ("K. Declaration and signatures", "The examiner's declaration and the examiner, peer reviewer and authoriser.",
     ("SWGDE-18-Q-002",), "A review is recorded with --review-report; a correction is a supplementary report (--supplement)."),
    ("L. References", "Every provision the report cites, with document, edition and source.", (),
     "Open the source and check the provision says what the report says."),
    ("Files next to the report", ".sha256 digest, .tsr timestamp, .p7s signature, .json data and .case.jsonld (CASE/UCO).",
     ("ISO27001-A.5.28",), "cybershield --reports lists what protects each report."),
)


def report_guide_text(juris="EU"):
    """Teaching guide to the forensic report: each section, why it is there and how to check it. Not evidence."""
    out = ["HOW TO READ AND CHECK A CYBERSHIELD FORENSIC REPORT", ""]
    for name, what, refs, check in REPORT_GUIDE:
        out += [name.upper(), "  " + what]
        if refs:
            out.append("  Why: " + "; ".join(f"{label} ({title})" for label, title, _, _ in related_provisions(refs, juris)))
        out += ["  Check: " + check, ""]
    out.append("Teaching notes: not part of the evidence. MIT License | Educational & lab use only (no warranties).")
    return "\n".join(out)


REPORT_PREFIX = {"incident": "SECURITY-INCIDENT", "volatile": "VOLATILE-STATE", "custody": "CHAIN-OF-CUSTODY"}


def _execute_forensic_action(action, alert_data, cfg, base_ev):
    kind = {"ram": "volatile"}.get(action, action)
    if kind not in REPORT_PREFIX:
        raise ValueError(f"unknown action {action!r}")
    ts_id = utc_stamp("%Y%m%d-%H%M%S-%fZ")
    rule = re.sub(r"[^A-Za-z0-9-]", "", str(alert_data.get("id", "manual")))[:24] or "manual"
    case_id = f"CASE-{rule}-{ts_id}"
    out_dir, ev_dir = os.path.join(base_ev, REPORTS_DIR), os.path.join(base_ev, case_id)
    master, working = os.path.join(ev_dir, "01_IMMUTABLE_MASTER"), os.path.join(ev_dir, "02_WORKING_COPY")
    for d in (out_dir, master, working):
        os.makedirs(d, mode=0o700, exist_ok=True)
    ev = {"case_id": case_id, "master": master, "working": working,
          "report_path": os.path.join(out_dir, f"{REPORT_PREFIX[kind]}-{ts_id}.pdf")}
    model = build_report_model(kind, alert_data, cfg, ev)
    if kind == "custody":
        record = os.path.join(ev_dir, "CHAIN-OF-CUSTODY.txt")
        _write_private(record, "\n".join(" | ".join(r) for r in model["custody"]) + "\n" + model["disposition"] + "\n")
    try:
        path = render_report_pdf(model, ev["report_path"])
    except Exception as e:  # noqa: BLE001 - the evidence is already taken and sealed: never leave it without a report
        path = render_report_text(model, ev["report_path"][:-4] + ".txt")
        print(f"[WARN] The PDF could not be laid out ({type(e).__name__}: {str(e)[:160]}); the report was written as "
              f"text instead: {path}", file=sys.stderr)
        if os.path.exists(ev["report_path"]):
            os.remove(ev["report_path"])                                # a half-written PDF is not a report
    _LAST_MODEL[path] = model
    return path


_LAST_MODEL = {}
LAST_REPORT_NOTES = []          # messages of the last export (timestamp, seal), shown by the console
