

# --------------------------------------------------------------------------- citation cards and findings (v5.5.2)
# Every alert, explanation, control, playbook and risk scenario cites provisions from the verified table
# (rules/references.json). A citation card says WHICH provision (document, edition, article / clause / item), WHAT KIND
# it is for you (mandatory, conditional, good practice, a method reference or context, from your framing), WHY it is
# cited here and HOW CyberShield applies it. Hand-written reasons (rules/learn/citations.json) win over the reasons built
# from the object's own fields. A mapping says what something supports; it is never a statement of compliance.

FRAMINGS = {"home": "a private person at home", "business": "a small business or a professional",
            "nis2": "an essential or important entity under NIS2 (in Portugal, the RJC)"}
APPLICABILITY_LABELS = {"mandatory": "mandatory", "conditional": "applies only in some cases", "good-practice": "good practice",
                        "method": "method reference", "context": "context (not binding on you)"}
CITATIONS_PATHS = ["/etc/cybershield/citations.json", os.path.join(os.path.dirname(HERE), "rules", "learn", "citations.json")]
EXPLANATION_REFS = ("CSF-DE.AE-02", "ISO27001-A.8.16")      # recognising authorised activity is part of analysing events
PLAYBOOK_REFS = ("ISO27001-A.5.26", "CSF-RS.MA-02", "CSF-RS.AN-03")
SCENARIO_REFS = ("ISO27005-7.2.1", "ISO27005-7.3.2", "ISO31000-6.4.3", "FAIR-LEF", "FAIR-LM")   # how every scenario is assessed
FORBIDDEN_WORDING = re.compile(r"\b(compliant|complies with|ensures? compliance|guarantees? compliance|fully conformant|"
                               r"certified (secure|compliant))\b", re.I)
NOT_COMPLIANCE = "A mapping shows what this supports; it is not a statement of compliance and not legal advice."


def framing(profile=None):
    f = str((profile if profile is not None else load_risk_profile()).get("framing", "home"))
    return f if f in FRAMINGS else "home"


def set_framing(value, path=None):
    if value not in FRAMINGS:
        return False, f"Framing must be one of: {', '.join(FRAMINGS)}"
    save_risk_profile(None, path=path, extra={"framing": value})
    return True, (f"Framing set to '{value}' ({FRAMINGS[value]}). Citations now say what each provision means for you; "
                  "this is not legal advice.")


def load_citations(paths=None):
    for p in paths or CITATIONS_PATHS:
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data.get("citations"), dict):
                return {"citations": data["citations"], "by_ref": data.get("by_ref", {})}
        except (OSError, ValueError, AttributeError):
            continue
    return {"citations": {}, "by_ref": {}}


def applicability(rid, fr="home", table=None):
    """(level, label, note) of a provision for a framing; falls back to the document kind when the table is older."""
    table = table or load_references()
    ref = table["refs"].get(rid) or {}
    doc = table["docs"].get(ref.get("doc"), {})
    level, note = (doc.get("applicability") or {}).get(fr) or (
        ("context", "Law: whether it applies depends on who you are; set your framing with --framing.") if doc.get("kind") == "law"
        else ("good-practice", "Voluntary standard, framework or guidance."))
    return level, APPLICABILITY_LABELS.get(level, level), note


def _first_sentence(text):
    text = str(text or "").strip()
    m = re.match(r"(.+?[.!?])(\s|$)", text)
    return (m.group(1) if m else text)[:300]


def _why_how(kind, obj, rid, ref, label, by_ref=None):
    """Reasons built from the provision's hand-written reason (citations.json 'by_ref') or its title, and the object's
    own fields."""
    asks = (f"{label}: {by_ref[rid]}" if by_ref and by_ref.get(rid)
            else f"{label} asks for: {ref['title'][0].lower() + ref['title'][1:]}.")
    if kind == "rule":
        card = load_learn().get(obj.get("id"), {})
        why = f"{asks} Here: '{obj.get('title', '?')}'. {_first_sentence(card.get('why', ''))}".strip()
        ls = obj.get("logsource") or "the system logs"
        sensor = ls if isinstance(ls, str) else (ls.get("service") or ls.get("product") or "the system logs")
        how = (f"Rule {obj.get('id')} reads {sensor}; on a match it writes an alert to the hash-chained vault with the score "
               f"({obj.get('cvss', '?')}), the ATT&CK technique ({obj.get('mitre', '-')}) and the log line as evidence, and you "
               "close it with a verdict and a note.")
    elif kind == "control":
        why = f"{asks} Here: '{obj.get('title', '?')}', a way to meet it on this computer. {_first_sentence(obj.get('why', ''))}".strip()
        if obj.get("check") == "declared":
            how = "You declare it in the risk profile (yes / partly / no); CyberShield keeps the answer and its date and counts it in the risk register."
        else:
            fixes = "; ".join(fx.get("title", "") for fx in obj.get("fix", [])[:2])
            how = (f"CyberShield checks it on this computer ({obj.get('check')}) and shows the evidence"
                   + (f"; to fix: {fixes}." if fixes else "."))
    elif kind == "explanation":
        why = f"{asks} Here: {obj.get('title', '?').lower()}."
        how = (f"Explanation {obj.get('id')} matches alerts of {', '.join(obj.get('rules', []))} in its '{obj.get('window')}' "
               "window and records them as explained with this reason; anything outside the pattern still alerts.")
    elif kind == "playbook":
        why = f"{asks} Here: the playbook '{obj.get('title', '?')}'."
        how = (f"{len(obj.get('steps', []))} ordered steps, with commands filled from the alert's own log line; each step you "
               "record goes to the vault with its result.")
    elif kind == "scenario":
        why = f"{asks} Scenario '{obj.get('title', '?')}' is assessed with it in the risk register."
        how = ("Likelihood and impact on the 5 x 5 scale, the controls that reduce it, the alerts that raise it and, where "
               "estimated, the yearly loss in euros (FAIR).")
    else:
        why, how = asks, "Shown so you can check the source."
    return why, how


def citation_cards(kind, obj, refs=None, fr=None, juris="EU", table=None, notes=None):
    """[{label, document, edition, url, kind, level, applicability, note, why, how, written, verified}] for an object.
    With a national jurisdiction (PT), each EU provision is followed by its national counterpart."""
    table = table or load_references()
    fr = fr or framing()
    notes = load_citations() if notes is None else notes
    own = notes.get("citations", {}).get(str(obj.get("id", "")), {})
    out = []
    for label, title, note, rid in related_provisions(refs if refs is not None else obj.get("refs", []), juris, table):
        ref, doc = table["refs"][rid], table["docs"][table["refs"][rid]["doc"]]
        level, lab, why_level = applicability(rid, fr, table)
        why, how = _why_how(kind, obj, rid, ref, label, notes.get("by_ref"))
        written = rid in own
        if written:
            why, how = own[rid].get("why", why), own[rid].get("how", how)
        out.append({"ref": rid, "label": label, "title": title, "document": doc.get("name", ""), "edition": doc.get("edition", ""),
                    "url": doc.get("url", ""), "kind": doc.get("kind", ""), "level": level, "applicability": lab,
                    "applicability_note": why_level + (f" {note}" if note else ""), "why": why, "how": how,
                    "written": written, "verified": table.get("verified", "?")})
    return out


def cards_text(cards, indent="  "):
    out = []
    for c in cards:
        out += [f"{indent}{c['label']} — {c['title']}",
                f"{indent}  Kind: {c['kind']} | For you: {c['applicability']} — {c['applicability_note']}",
                f"{indent}  Why:  {c['why']}",
                f"{indent}  How:  {c['how']}",
                f"{indent}  Source: {c['document']} ({c['edition']}), verified {c['verified']}"]
    return out


def citation_problems(notes, refs):
    """Hand-written reasons must name provisions that exist in the reference table and use controlled wording."""
    problems = []
    for rid, why in notes.get("by_ref", {}).items():
        if rid not in refs:
            problems.append(f"citations: by_ref {rid} is not in the reference table")
        if FORBIDDEN_WORDING.search(str(why)):
            problems.append(f"citations: by_ref {rid} claims compliance")
    for oid, per in notes.get("citations", {}).items():
        for rid, wh in per.items():
            if rid not in refs:
                problems.append(f"citations: {oid} -> {rid} is not in the reference table")
            if not (wh.get("why") and wh.get("how")):
                problems.append(f"citations: {oid} -> {rid} needs both 'why' and 'how'")
    return problems


def citable_objects():
    """{id: (kind, object, refs)} for everything CyberShield cites: rules, controls, scenarios, explanations, playbooks."""
    objs = {}
    for r in load_sigma_rules("linux") + load_sigma_rules("windows"):
        objs[r["id"]] = ("rule", r, r.get("refs", []))
    data = load_controls()
    for c in data.get("controls", []):
        objs[c["id"]] = ("control", c, c.get("refs", []))
    for sc in data.get("scenarios", []):
        objs[sc["id"]] = ("scenario", sc, sc.get("refs") or list(SCENARIO_REFS))
    for e in load_explanations().get("explanations", []):
        objs[e["id"]] = ("explanation", e, e.get("refs") or list(EXPLANATION_REFS))
    for key, pb in load_playbooks().get("playbooks", {}).items():
        objs[key] = ("playbook", dict(pb, id=key), pb.get("refs") or list(PLAYBOOK_REFS))
    return objs


def cite_text(oid, juris="EU", fr=None):
    objs = citable_objects()
    if oid not in objs:
        near = sorted(k for k in objs if k.lower().startswith(str(oid).lower()[:6]))[:8]
        return False, f"Nothing called {oid}." + (f" Did you mean: {', '.join(near)}?" if near else "")
    kind, obj, refs = objs[oid]
    fr = fr or framing()
    cards = citation_cards(kind, obj, refs, fr, juris)
    head = [f"CITATIONS FOR {oid} — {obj.get('title', '')} ({kind})",
            f"Framing: {fr} ({FRAMINGS[fr]}); change it with cybershield --framing home|business|nis2.", ""]
    return True, "\n".join(head + cards_text(cards, "") + ["", NOT_COMPLIANCE, "MIT License | no warranty."])


def make_finding(kind, oid, title, status, severity=None, evidence="", refs=(), attack="", eur=None, when=None, extra=None):
    """One shape for everything CyberShield reports (schema cybershield.finding/1): alerts, controls, explanations and,
    from v5.6, anomalies and host findings. Citations are the cards above."""
    f = {"schema": "cybershield.finding/1", "kind": kind, "id": oid, "title": title, "status": status,
         "severity": severity, "evidence": evidence, "refs": list(refs or []), "attack": attack or "",
         "eur_per_year": eur, "when": when or utc_stamp()}
    f.update(extra or {})
    return f


def findings(cfg, results=None, alerts=None, states=None, fr=None):
    """Controls not passing and open alerts, as findings with their citation cards."""
    data = load_controls()
    results = assess_controls(data=data) if results is None else results
    fr = fr or framing()
    out = []
    for c, st, ev in results:
        if st != "PASS":
            f = make_finding("control", c["id"], c["title"], st, evidence=ev, refs=c.get("refs", []),
                             extra={"domain": c.get("domain", "cyber")})
            f["citations"] = citation_cards("control", c, c.get("refs", []), fr)
            out.append(f)
    try:
        pool = all_alerts(cfg) if alerts is None else alerts
        states = alert_states(cfg) if states is None else states
    except OSError:
        pool, states = [], {}
    rules = {r["id"]: r for r in load_sigma_rules("linux")}
    for a in pool:
        st = states.get(a.get("entry_digest"), {})
        if st.get("state") == "closed":
            continue
        rule = rules.get(a.get("id"), {})
        f = make_finding("alert", a.get("entry_digest", "")[:16], a.get("title", ""), st.get("state", "new"),
                         severity=a.get("cvss"), evidence=str(a.get("details", ""))[:500], refs=rule.get("refs", []),
                         attack=a.get("mitre", ""), when=a.get("timestamp"), extra={"rule": a.get("id")})
        f["citations"] = citation_cards("rule", rule or {"id": a.get("id")}, rule.get("refs", []), fr)
        out.append(f)
    return out


# Subcommands: "cybershield risk fair RSK-THEFT" is "cybershield --fair RSK-THEFT". The flags keep working.
SUBCOMMANDS = {
    ("alerts", "list"): ["--list"], ("alerts", "triage"): ["--triage"], ("alerts", "close"): ["--close"],
    ("alerts", "close-rule"): ["--close-rule"], ("alerts", "evidence"): ["--evidence"], ("logs", "blackbox"): ["--blackbox-verify"], ("logs", "offline-copy"): ["--offline-copy"], ("host", "memory"): ["--memory-image"], ("host", "volatile"): ["--volatile"], ("custody", "show"): ["--custody"], ("custody", "transfer"): ["--custody-transfer"], ("host", "timeline"): ["--timeline"], ("host", "import"): ["--import-logs"], ("intel", "status"): ["--intel"],
    ("intel", "hunt"): ["--intel-hunt"], ("intel", "export"): ["--stix-export"], ("host", "install-avml"): ["--install-avml"], ("alerts", "reopen"): ["--reopen"], ("alerts", "explain"): ["--explain"],
    ("alerts", "metrics"): ["--metrics"], ("alerts", "explained"): ["--explained"], ("alerts", "ask"): ["--alerts-ask"],
    ("risk", "register"): ["--risks"], ("risk", "centre"): ["--risk-centre"], ("risk", "fair"): ["--fair"],
    ("risk", "fair-set"): ["--fair-set"], ("risk", "insurance"): ["--insurance"], ("risk", "third-parties"): ["--third-parties"],
    ("risk", "third-party-set"): ["--third-party-set"], ("risk", "profile"): ["--risk-profile"], ("risk", "bia"): ["--bia"],
    ("risk", "report"): ["--risk-report"], ("risk", "standards"): ["--risk-standards"], ("risk", "treat"): ["--treat"],
    ("risk", "framing"): ["--framing"],
    ("host", "controls"): ["--controls"], ("host", "scan"): ["--scan"], ("host", "doctor"): ["--doctor"],
    ("host", "changes"): ["--changes"], ("host", "privacy"): ["--privacy-scan"],
    ("detect", "prove"): ["--prove-it"], ("detect", "proofs"): ["--proofs"], ("detect", "map"): ["--attack-map"],
    ("detect", "coverage"): ["--coverage"], ("detect", "actors"): ["--actors"],
    ("assistant", "ask"): ["--ask"], ("assistant", "setup"): ["--assistant-setup"], ("assistant", "status"): ["--assistant-status"],
    ("assistant", "eval"): ["--assistant-eval"],
    ("assistant", "harden"): ["--assistant-harden"], ("assistant", "verify"): ["--assistant-verify"],
    ("assistant", "redteam"): ["--assistant-redteam"], ("assistant", "session"): ["--session-story"],
    ("detect", "report"): ["--report-coverage"],
    ("learn", "academy"): ["--academy"], ("learn", "lesson"): ["--lesson"], ("learn", "glossary"): ["--glossary"],
    ("learn", "lab"): ["--lab"], ("learn", "cases"): ["--case-studies"], ("learn", "replay"): ["--replay"],
    ("content", "update"): ["--update-content"], ("content", "check"): ["--check-content"],
    ("content", "rollback"): ["--rollback-content"],
    ("cite",): ["--cite"], ("findings",): ["--findings"],
    ("host", "analyse"): ["--host-analyse"], ("host", "analyze"): ["--host-analyse"], ("host", "review"): ["--host-review"],
    ("host", "gui"): ["--host-gui"], ("host", "accept"): ["--host-accept"], ("leads", "confirm"): ["--lead-confirm"], ("leads", "reject"): ["--lead-reject"],
    ("leads",): ["--leads"], ("logs", "review"): ["--log-review"], ("summary",): ["--summary"], ("logs", "origin"): ["--log-origin"], ("detection", "health"): ["--detection-health"],
}


def expand_subcommand(argv):
    """argv with a leading subcommand ('risk fair', 'cite') turned into its flag; anything else unchanged."""
    argv = list(argv)
    for n in (2, 1):
        if len(argv) >= n and tuple(argv[:n]) in SUBCOMMANDS:
            return SUBCOMMANDS[tuple(argv[:n])] + argv[n:]
    return argv


def subcommands_text():
    groups = {}
    for words, flags in SUBCOMMANDS.items():
        groups.setdefault(words[0], []).append((" ".join(words), " ".join(flags)))
    out = ["SUBCOMMANDS (each is the same as its flag; the flags keep working)", ""]
    for g, rows in groups.items():
        out += [f"  cybershield {w:<28} = cybershield {f}" for w, f in rows] + [""]
    return "\n".join(out)
