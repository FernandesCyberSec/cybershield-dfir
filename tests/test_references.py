"""v4.18: every legal, standard and framework reference comes from one verified table (rules/references.json)."""
import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
TABLE = json.load(open(os.path.join(ROOT, "rules", "references.json"), encoding="utf-8"))
RULES = json.load(open(os.path.join(ROOT, "rules", "sigma_rules.json"), encoding="utf-8"))

# Provision formats: law articles with paragraph and point, ISO Annex A controls, ISO clauses, CSF subcategories, RFC sections.
FORMATS = {"law": r"^Art\. \d+(\(\d+\))?(\([a-z]\))?$", "ISO27001": r"^(A\.[5-8]\.\d{1,2}|\d+(\.\d+)*( [a-z]\)( \d\))?)?)$", "ISO27037": r"^\d+(\.\d+){1,2}$",
           "ISO27042": r"^\d+(\.\d+){1,2}$", "CSF": r"^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$", "RFC3227": r"^Section \d(\.\d)?$"}


def test_table_is_complete_and_well_formed():
    assert TABLE["verified"] == "2026-12-18" and len(TABLE["refs"]) >= 70
    for rid, ref in TABLE["refs"].items():
        doc = TABLE["docs"][ref["doc"]]
        assert doc["url"].startswith("https://") and doc["edition"] and doc["short"] and ref["title"], rid
        fmt = FORMATS.get("law" if doc["kind"] == "law" else ref["doc"])
        if fmt:
            assert re.match(fmt, ref["provision"]), (rid, ref["provision"])
        for juris, ids in ref.get("national", {}).items():
            assert juris in cs.JURISDICTIONS and all(TABLE["refs"][i]["doc"] in ("RJC", "L58") for i in ids), rid


def test_known_provisions_say_what_the_law_says():
    """Spot checks against the official texts (EUR-Lex, Diário da República)."""
    r = TABLE["refs"]
    assert r["NIS2-23-4-a"]["provision"] == "Art. 23(4)(a)" and "24 hours" in r["NIS2-23-4-a"]["title"]
    assert r["NIS2-23-4-b"]["provision"] == "Art. 23(4)(b)" and "72 hours" in r["NIS2-23-4-b"]["title"]
    assert "incident handling" in r["NIS2-21-2-b"]["title"] and "supply chain" in r["NIS2-21-2-d"]["title"]
    assert r["GDPR-33-1"]["provision"] == "Art. 33(1)" and "72 hours" in r["GDPR-33-1"]["title"]
    assert r["NIS2-23-4-a"]["national"]["PT"] == ["RJC-42-1"] and "24 hours" in r["RJC-42-1"]["title"]
    assert "30 working days" in r["RJC-44-1"]["title"] and "CNPD" in r["L58-3"]["title"]
    assert "24 months" in r["RJC-27-1-a"]["note"]                 # Art. 27 measures apply later (DL 125/2025, Art. 10(2))
    assert TABLE["docs"]["SP80061"]["edition"].startswith("Revision 3")


def test_every_rule_cites_only_table_provisions():
    for rule in RULES:
        assert rule["refs"], rule["id"]
        assert all(i in TABLE["refs"] for i in rule["refs"]), rule["id"]
        assert rule["compliance"] == cs_line(rule["refs"]), rule["id"]
        assert "Art. 23 |" not in rule["compliance"] and not rule["compliance"].endswith("Art. 23")   # never a bare article


def cs_line(ids):
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import sigma_compile
    return sigma_compile.compliance_line(ids, TABLE)


def test_no_bare_or_outdated_citation_in_the_engine():
    src = open(os.path.join(ROOT, "linux", "cybershield_linux.py"), encoding="utf-8").read()
    assert not re.search(r"NIST SP 800-61(?!r3)", src)                 # Rev. 2 was superseded in April 2025
    assert not re.search(r"ISO/IEC 270(37|41|42)(?!:20)", src.replace("ISO/IEC 27037:2012", ""))
    assert "18-Q-001-2.1" in src and "18-Q-002-1.0" in src


def test_related_provisions_with_and_without_portugal():
    ids = ["NIS2-23-4-a", "GDPR-33-1", "ISO27001-A.8.16"]
    eu = [label for label, *_ in cs.related_provisions(ids, "EU")]
    pt = [label for label, *_ in cs.related_provisions(ids, "PT")]
    assert eu == ["NIS2 Art. 23(4)(a)", "GDPR Art. 33(1)", "ISO/IEC 27001:2022 A.8.16"]
    assert pt == ["NIS2 Art. 23(4)(a)", "RJC (DL 125/2025) Art. 42(1)", "GDPR Art. 33(1)", "Law 58/2019 Art. 3",
                  "ISO/IEC 27001:2022 A.8.16"]
    assert cs.jurisdiction({"jurisdiction": "pt"}) == "PT" and cs.jurisdiction({"jurisdiction": "XX"}) == "EU"
    assert cs.jurisdiction({}) == "EU"


def test_explain_shows_the_provisions():
    text = cs.explain_rule("cs-lin-024", juris="PT")
    assert "RELATED PROVISIONS" in text and "not a statement of compliance" in text
    assert "NIS2 Art. 23(4)(a)" in text and "RJC (DL 125/2025) Art. 42(1)" in text and "GDPR Art. 33(1)" in text
    assert "RJC" not in cs.explain_rule("cs-lin-024")


@pytest.fixture
def report(tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "run_safe", lambda cmd, *a, **k: "x\n")
    ev = {"case_id": "CASE-t", "master": str(tmp_path / "m"), "working": str(tmp_path / "w"),
          "report_path": str(tmp_path / "R" / "REPORT-1.pdf")}
    for d in (ev["master"], ev["working"]):
        os.makedirs(d)
    rule = next(r for r in cs.load_sigma_rules("linux") if r["id"] == "cs-lin-024")

    def build(juris):
        al = dict(rule, timestamp="2026-12-08T13:00:00Z", details='key="cs_honeytoken"')
        master = tmp_path / f"m-{juris}-{len(os.listdir(tmp_path))}"     # each acquisition gets its own folder: exhibits
        master.mkdir()                                                   # are read-only once hashed
        return cs.build_report_model("incident", al, {"vault_log": str(tmp_path / "a.log"), "jurisdiction": juris},
                                     dict(ev, master=str(master)))
    return build, tmp_path


def test_report_maps_its_method_and_lists_every_reference(report):
    build, tmp_path = report
    m = build("PT")
    method = dict(m["method"])
    assert "RFC 3227 Section 2.1" in method["Order of collection: most volatile first"]
    custody = next(v for k, v in method.items() if k.startswith("Chain of custody"))
    assert "ISO/IEC 27037:2012 6.1" in custody and "NIST SP 800-86 3.1.2" in custody and "ACPO GPG v5 Principle 3" in " ".join(method.values())
    assert "ISO/IEC 27041:2015" in method["Tool validation status"]
    labels = [label for label, _ in m["provisions"]]
    assert "RJC (DL 125/2025) Art. 42(1)" in labels and "Law 58/2019 Art. 3" in labels
    assert any("NIS2 Art. 23(3)" in n for n in m["provision_notes"]) and any("GDPR Art. 33(5)" in n for n in m["provision_notes"])
    cited = " ".join(a for a, _ in m["references"])
    for label in labels + ["RFC 3227 Section 2.1", "NIS2 Art. 23(3)", "GDPR Art. 5(1)(f)", "SWGDE 18-Q-002-1.0"]:
        assert label in cited, label                                        # annex L lists everything the report cites
    text = open(cs.render_report_text(m, str(tmp_path / "r.txt")), encoding="utf-8").read()
    assert "L. References" in text and "eur-lex.europa.eu" in text and "diariodarepublica.pt" in text
    eu = build("EU")
    assert not any("RJC" in a for a, _ in eu["references"]) and eu["jurisdiction"] == "EU"


def test_pdf_has_the_references_annex(report):
    rl_config = pytest.importorskip("reportlab.rl_config")
    build, tmp_path = report
    m = build("EU")
    rl_config.pageCompression = 0
    data = open(cs.render_report_pdf(m, str(tmp_path / "R" / "x.pdf")), "rb").read()
    assert b"L. References" in data and b"Method and the provisions it follows" in data
