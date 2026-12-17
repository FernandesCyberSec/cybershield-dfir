#!/usr/bin/env python3
"""
Compile CyberShield's Sigma rules (rules/sigma/**/*.yml) into the JSON the engines read (rules/sigma_rules.json).

The source of truth is standard Sigma (validated in CI with `sigma check` and converted to Splunk / ES|QL).
The engines evaluate a subset of Sigma; anything outside it is a compile error, so a rule is never silently weakened:

  * logsources: linux/auth, linux/auditd, linux/cybershield_fim, linux/cybershield_health, linux/cybershield_intel, linux/syslog, suricata/fast_log, windows/security, windows/system, windows/powershell,
    windows/sysmon, windows/cybershield, and the Windows categories process_creation and network_connection (Sysmon 1, 3)
  * keyword identifiers (list of strings, OR within the list), case-insensitive substring match
  * Windows field identifiers: EventID (one value) plus fields with no modifier, |contains, |startswith, |endswith
  * conditions: identifiers joined by 'and', each optionally negated, plus 'not 1 of prefix*'
  * correlation rules of type event_count (gte N, timespan, one group-by field) referencing one base rule:
      - without their own `cybershield.id` they turn the base rule into a threshold rule (single events stay silent);
      - with their own id they become a separate escalation rule (Linux engine): every base event still alerts and
        the correlation adds a higher alert when the count is reached
  * CyberShield metadata in a top-level `cybershield:` block (engine id, score, SLA, MITRE names, ...)
  * `cybershield.path_exclude` (auditd rules, Linux engine): regexes on the full paths of the event's PATH records;
    an event whose every file matches is a routine rotation and does not alert (the program is not trusted, the file is)
  * Sigma `falsepositives` are kept, so the consoles and reports show the known benign causes next to each alert

Usage:
  python3 tools/sigma_compile.py            write rules/sigma_rules.json
  python3 tools/sigma_compile.py --check    exit 1 if rules/sigma_rules.json is out of date
"""
import argparse
import glob
import json
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIGMA_DIR = os.path.join(ROOT, "rules", "sigma")
OUTPUT = os.path.join(ROOT, "rules", "sigma_rules.json")

LOGSOURCES = {
    ("linux", "auth"): ("linux", "/var/log/auth.log"),
    ("suricata", "fast_log"): ("linux", "/var/log/suricata/fast.log"),
    ("linux", "auditd"): ("linux", "/var/log/audit/audit.log"),
    ("linux", "cybershield_fim"): ("linux", "/var/log/cybershield/fim.log"),     # written by the engine's file integrity monitor
    ("linux", "cybershield_health"): ("linux", "/var/log/cybershield/health.log"),  # written by the engine's health monitor (clock)
    ("linux", "cybershield_behaviour"): ("linux", "/var/log/cybershield/behaviour.log"),  # engine's behaviour monitor (v4.27)
    ("linux", "cybershield_intel"): ("linux", "/var/log/cybershield/intel.log"),  # engine's threat indicator matching (v6.5)
    ("linux", "opensnitch"): ("linux", "/var/log/syslog"),        # OpenSnitch connection events (Server.Loggers, syslog)
    ("linux", "syslog"): ("linux", "/var/log/syslog"),            # the system log itself (rsyslog)
    ("windows", "security"): ("windows", "Security"),
    ("windows", "system"): ("windows", "System"),
    ("windows", "powershell"): ("windows", "Microsoft-Windows-PowerShell/Operational"),    # script block logging (4104)
    ("windows", "sysmon"): ("windows", "Microsoft-Windows-Sysmon/Operational"),
    ("windows", "cybershield"): ("windows", "CyberShield"),     # the Windows monitor's own checks: integrity, indicators
}
# Generic Sigma categories on Windows, read from Sysmon: (log, event ID). Rules use the category, as Sigma asks, so that any
# backend can map them to its own source; the engine reads them from Sysmon.
WINDOWS_CATEGORIES = {
    "process_creation": ("Microsoft-Windows-Sysmon/Operational", 1),
    "network_connection": ("Microsoft-Windows-Sysmon/Operational", 3),
}
FIELD_OPS = {None: "equals", "contains": "contains", "startswith": "startswith", "endswith": "endswith"}
GROUP_BY = {"src_ip": "ip", "SourceIp": "ip", "IpAddress": "ip", "TargetUserName": "user", "User": "user", "user": "user",
            "ses": "session",                                          # auditd login session
            "PATH": "path", "profile": "profile"}                      # OpenSnitch program, AppArmor profile
DISTINCT = {"exe": "exe"}                                     # value_count correlations: distinct auditd executables
METADATA = ["cvss", "sla", "vector", "tactic", "mitre", "cwe", "sensor", "references", "group_by", "suppress_sec", "note", "skip_during_shutdown",
            "path_exclude", "rotate_logs"]
KEY_ORDER = ["id", "title", "platform", "logsource", "event_id", "keyword_groups", "keywords_exclude", "field_selections",
             "threshold", "group_by", "suppress_sec", "cvss", "severity", "sla", "vector", "tactic", "mitre", "cwe",
             "sensor", "compliance", "refs", "note", "skip_during_shutdown", "path_exclude", "rotate_logs", "falsepositives", "sigma_id", "sigma_correlation_id", "correlation_of", "tags"]


class CompileError(Exception):
    pass


def sigma_string(value, where):
    """Resolves Sigma escapes; unescaped wildcards are not supported by the engines."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise CompileError(f"{where}: unsupported value {value!r}")
    text, out, i = str(value), [], 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            out.append(text[i + 1])
            i += 2
            continue
        if c in "*?" and isinstance(value, str):
            raise CompileError(f"{where}: wildcard '{c}' in {text!r} is not supported by the engines (escape it as \\{c})")
        out.append(c)
        i += 1
    return "".join(out)


def parse_condition(condition, identifiers, where):
    """Returns [(negate, identifier)] for 'a and not b and not 1 of filter_*'."""
    if isinstance(condition, list):
        if len(condition) != 1:
            raise CompileError(f"{where}: only one condition is supported")
        condition = condition[0]
    if not isinstance(condition, str) or re.search(r"[()|]|\bor\b|\ball of\b", condition):
        raise CompileError(f"{where}: unsupported condition {condition!r} (use 'and', 'not' and 'not 1 of x*')")
    terms = []
    for part in re.split(r"\s+and\s+", condition.strip()):
        negate = part.startswith("not ")
        name = part[4:].strip() if negate else part.strip()
        m = re.fullmatch(r"1 of (\w+)\*", name)
        if m:
            if not negate:
                raise CompileError(f"{where}: '1 of' is only supported negated ('not 1 of {m.group(1)}*')")
            matched = sorted(i for i in identifiers if i.startswith(m.group(1)))
            if not matched:
                raise CompileError(f"{where}: no identifiers match {name!r}")
            terms += [(True, i) for i in matched]
        elif name in identifiers:
            terms.append((negate, name))
        else:
            raise CompileError(f"{where}: unknown identifier {name!r}")
    if not any(not neg for neg, _ in terms):
        raise CompileError(f"{where}: the condition needs at least one positive identifier")
    return terms


def compile_detection(doc, where):
    ls = doc.get("logsource") or {}
    key = (ls.get("product"), ls.get("service"))
    category_event = None
    if ls.get("product") == "windows" and ls.get("category") in WINDOWS_CATEGORIES and not ls.get("service"):
        (platform, path), category_event = ("windows", WINDOWS_CATEGORIES[ls["category"]][0]), WINDOWS_CATEGORIES[ls["category"]][1]
    elif key not in LOGSOURCES or ls.get("category"):
        raise CompileError(f"{where}: unsupported logsource {ls!r}")
    else:
        platform, path = LOGSOURCES[key]
    det = dict(doc.get("detection") or {})
    condition = det.pop("condition", None)
    det.pop("timeframe", None)
    out = {"platform": platform}
    if path:
        out["logsource"] = path
    groups, exclude, selections = [], [], []
    for negate, name in parse_condition(condition, det.keys(), where):
        value = det[name]
        if isinstance(value, list) and value and all(not isinstance(v, (dict, list)) for v in value):
            words = [sigma_string(v, f"{where}:{name}") for v in value]
            (exclude.extend if negate else groups.append)(words)
            continue
        if not isinstance(value, dict) or platform != "windows":
            raise CompileError(f"{where}:{name}: field selections are only supported for windows rules")
        conditions = []
        for field_spec, wanted in value.items():
            field, *mods = field_spec.split("|")
            if field == "EventID" and not mods:
                if negate or isinstance(wanted, list) or "event_id" in out:
                    raise CompileError(f"{where}:{name}: EventID must be one positive value")
                out["event_id"] = int(wanted)
                continue
            if len(mods) > 1 or (mods[0] if mods else None) not in FIELD_OPS:
                raise CompileError(f"{where}:{name}: unsupported modifier in {field_spec!r}")
            values = wanted if isinstance(wanted, list) else [wanted]
            conditions.append({"field": field, "op": FIELD_OPS[mods[0] if mods else None],
                               "values": [sigma_string(v, f"{where}:{name}") for v in values]})
        if conditions:
            selections.append({"negate": negate, "conditions": conditions})
    if category_event is not None:
        if "event_id" in out:
            raise CompileError(f"{where}: a '{ls['category']}' rule takes no EventID (it is {category_event})")
        out["event_id"] = category_event
    if platform == "windows" and "event_id" not in out:
        raise CompileError(f"{where}: windows rules need an EventID selection")
    if platform == "linux" and not groups:
        raise CompileError(f"{where}: linux rules need at least one positive keyword list")
    if groups:
        out["keyword_groups"] = groups
    if exclude:
        out["keywords_exclude"] = exclude
    if selections:
        out["field_selections"] = selections
    return out


def timespan_seconds(value, where):
    m = re.fullmatch(r"(\d+)([smhd])", str(value))
    if not m:
        raise CompileError(f"{where}: unsupported timespan {value!r}")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def load_documents(sigma_dir):
    docs = []
    for path in sorted(glob.glob(os.path.join(sigma_dir, "**", "*.yml"), recursive=True)):
        with open(path, "r", encoding="utf-8") as f:
            for n, doc in enumerate(yaml.safe_load_all(f)):
                if doc:
                    docs.append((f"{os.path.relpath(path, ROOT)}#{n}", doc))
    return docs


def compile_rules(sigma_dir=SIGMA_DIR):
    docs = load_documents(sigma_dir)
    rules, by_ref = {}, {}
    for where, doc in docs:
        if "correlation" in doc:
            continue
        meta = doc.get("cybershield") or {}
        if not meta.get("id"):
            raise CompileError(f"{where}: missing cybershield.id")
        rule = {"id": meta["id"], "title": doc["title"], **compile_detection(doc, where),
                "severity": str(doc.get("level", "medium")).upper(), "sigma_id": doc["id"], "tags": doc.get("tags", []),
                "falsepositives": [str(f) for f in doc.get("falsepositives") or []]}
        rule.update({k: meta[k] for k in METADATA if k in meta})
        if rule["id"] in rules:
            raise CompileError(f"{where}: duplicate engine id {rule['id']}")
        rules[rule["id"]] = rule
        for ref in (doc.get("name"), doc.get("id")):
            if ref:
                by_ref[ref] = rule
    for where, doc in docs:
        if "correlation" not in doc:
            continue
        c = doc["correlation"]
        if c.get("type") not in ("event_count", "value_count") or len(c.get("rules", [])) != 1:
            raise CompileError(f"{where}: only event_count / value_count correlations over one rule are supported")
        base = by_ref.get(c["rules"][0])
        if base is None:
            raise CompileError(f"{where}: unknown base rule {c['rules'][0]!r}")
        cond = c.get("condition") or {}
        if set(cond) - {"field"} != {"gte"}:
            raise CompileError(f"{where}: only 'gte' correlation conditions are supported")
        group_fields = c.get("group-by") or []
        if len(group_fields) > 1:
            raise CompileError(f"{where}: at most one group-by field is supported")
        threshold = {"count": int(cond["gte"]), "window_sec": timespan_seconds(c.get("timespan"), where)}
        if c["type"] == "value_count":
            field = cond.get("field") or c.get("field")
            if field not in DISTINCT:
                raise CompileError(f"{where}: unsupported value_count field {field!r}")
            threshold["distinct"] = DISTINCT[field]
        if group_fields:
            if group_fields[0] not in GROUP_BY:
                raise CompileError(f"{where}: unsupported group-by field {group_fields[0]!r}")
            threshold["group_by"] = GROUP_BY[group_fields[0]]
            threshold["group_by_field"] = group_fields[0]
        meta = doc.get("cybershield") or {}
        if meta.get("id") and meta["id"] != base["id"]:          # separate escalation rule
            if base.get("platform") != "linux":
                raise CompileError(f"{where}: separate correlation rules are only supported by the Linux engine")
            if meta["id"] in rules:
                raise CompileError(f"{where}: duplicate engine id {meta['id']}")
            esc = {k: base[k] for k in ("platform", "logsource", "event_id", "keyword_groups", "keywords_exclude",
                                        "field_selections", "sigma_id") if k in base}
            esc.update({"id": meta["id"], "title": doc["title"], "threshold": threshold, "correlation_of": base["id"],
                        "severity": str(doc.get("level", "medium")).upper(), "sigma_correlation_id": doc["id"],
                        "falsepositives": [str(f) for f in doc.get("falsepositives") or []],
                        "tags": sorted(set(base.get("tags", [])) | set(doc.get("tags", [])))})
            esc.update({k: meta[k] for k in METADATA if k in meta})
            rules[esc["id"]] = esc
            continue
        base.update({"title": doc["title"], "threshold": threshold, "severity": str(doc.get("level", "medium")).upper(),
                     "sigma_correlation_id": doc["id"]})
        if doc.get("falsepositives"):
            base["falsepositives"] = [str(f) for f in doc["falsepositives"]]
        base.update({k: meta[k] for k in METADATA if k in meta})
        base["tags"] = sorted(set(base.get("tags", [])) | set(doc.get("tags", [])))
    attach_references(rules)
    out = []
    for rid in sorted(rules):
        r = rules[rid]
        if "cvss" not in r:
            raise CompileError(f"{rid}: missing cybershield.cvss (on the rule or its correlation)")
        out.append({k: r[k] for k in KEY_ORDER if k in r and r[k] not in (None, [], "")})
    return out


REFERENCES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rules", "references.json")


def ref_label(rid, table):
    """'NIS2 Art. 23(4)(a)', 'ISO/IEC 27001:2022 A.8.15', 'NIST CSF 2.0 DE.CM-09' from the reference table."""
    ref = table["refs"][rid]
    return f"{table['docs'][ref['doc']]['short']} {ref['provision']}".replace(" —", "")


def compliance_line(ids, table):
    """One line, provisions of the same document grouped: 'NIS2 Art. 23(4)(a) | ISO/IEC 27001:2022 A.5.18, A.8.2'."""
    groups = {}
    for i in ids:
        ref = table["refs"][i]
        groups.setdefault(table["docs"][ref["doc"]]["short"], []).append(ref["provision"])
    return " | ".join(f"{doc} {', '.join(p)}" for doc, p in groups.items())


def attach_references(rules, path=REFERENCES):
    """cybershield.references (ids of rules/references.json) -> 'refs' and the printed 'compliance' line."""
    with open(path, encoding="utf-8") as f:
        table = json.load(f)
    for r in rules.values():
        ids = r.pop("references", None)
        if not ids:
            raise CompileError(f"{r['id']}: missing cybershield.references (ids from rules/references.json)")
        unknown = [i for i in ids if i not in table["refs"]]
        if unknown:
            raise CompileError(f"{r['id']}: unknown reference id(s) {unknown}")
        r["refs"] = list(ids)
        r["compliance"] = compliance_line(ids, table)


def render(rules):
    return json.dumps(rules, indent=2, ensure_ascii=False) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="fail if the committed JSON is out of date")
    a = ap.parse_args(argv)
    try:
        text = render(compile_rules())
    except (CompileError, KeyError, ValueError, yaml.YAMLError) as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 2
    if a.check:
        with open(OUTPUT, "r", encoding="utf-8") as f:
            if f.read() != text:
                print("[ERROR] rules/sigma_rules.json is out of date: run python3 tools/sigma_compile.py", file=sys.stderr)
                return 1
        print(f"[OK] rules/sigma_rules.json matches {len(json.loads(text))} compiled Sigma rules.")
        return 0
    with open(OUTPUT, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"[OK] wrote {len(json.loads(text))} rules to rules/sigma_rules.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
