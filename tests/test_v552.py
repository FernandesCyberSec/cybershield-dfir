"""v5.5.2 foundations: ATT&CK licence notices, citation cards (provision, applicability for your framing, why, how),
controlled wording, the SLM's reference filter, findings and subcommands."""
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
DESIGNATION = "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
LICENSE_SENTENCE = ("Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation "
                    "and this license in any such copy.")
TABLE = json.load(open(os.path.join(ROOT, "rules", "references.json"), encoding="utf-8"))


def read(path):
    return open(os.path.join(ROOT, path), encoding="utf-8").read()


def test_attack_copies_carry_mitres_designation_and_licence():
    notice = read("NOTICE")
    assert DESIGNATION in notice and " ".join(LICENSE_SENTENCE.split()) in " ".join(notice.split())
    assert "No MITRE logo is used" in notice and "not affiliated" in notice
    lic = read("integrations/attack/LICENSE-ATTACK.txt")
    assert DESIGNATION in lic and " ".join(LICENSE_SENTENCE.split()) in " ".join(lic.split()) and "Disclaimers" in lic
    groups = json.loads(read("integrations/attack/attack_groups.json"))
    assert DESIGNATION in groups["notice"] and LICENSE_SENTENCE in groups["license"]
    layer = json.loads(read("integrations/attack/cybershield_layer.json"))
    assert DESIGNATION in layer["description"] and "Terms of Use" in layer["description"]
    assert "The MITRE Corporation. This work is reproduced" in read("docs/attack-coverage.svg")
    assert "LICENSE-ATTACK.txt" in read("tools/build_linux_installer.sh") and "LICENSE-ATTACK.txt" in read("linux/install-linux.sh")
    assert cs.ATTACK_DESIGNATION == DESIGNATION and cs.REPORT_TEXT["EN"]["mitre_notice"].startswith(DESIGNATION)
    assert "logo" not in read("README.md").lower().split("mitre")[0][-200:]       # no MITRE logo next to the name


def test_scope_provisions_are_in_the_table():
    r = TABLE["refs"]
    assert r["GDPR-2-2-c"]["provision"] == "Art. 2(2)(c)" and "purely personal or household activity" in r["GDPR-2-2-c"]["title"]
    assert r["NIS2-2-1"]["provision"] == "Art. 2(1)" and "Annex I or II" in r["NIS2-2-1"]["title"]
    assert r["NIS2-3"]["title"] == "Essential and important entities" and TABLE["verified"] == "2026-12-18"


def test_every_document_says_what_it_means_for_each_framing():
    for key, doc in TABLE["docs"].items():
        app = doc["applicability"]
        assert set(app) == set(cs.FRAMINGS), key
        for fr, (level, note) in app.items():
            assert level in cs.APPLICABILITY_LABELS and len(note) > 20, (key, fr)
        if doc["kind"] != "law":
            assert all(level in ("good-practice", "method") for level, _ in app.values()), key
    assert TABLE["docs"]["NIS2"]["applicability"]["home"][0] == "context"
    assert TABLE["docs"]["NIS2"]["applicability"]["business"][0] == "conditional"
    assert TABLE["docs"]["NIS2"]["applicability"]["nis2"][0] == "mandatory"
    assert "Art. 2(2)(c)" in TABLE["docs"]["GDPR"]["applicability"]["home"][1]


def test_everything_cited_has_cards_with_why_how_and_applicability():
    objs = cs.citable_objects()
    kinds = {k for k, _, _ in objs.values()}
    assert kinds == {"rule", "control", "scenario", "explanation", "playbook"}
    for oid, (kind, obj, refs) in objs.items():
        assert refs, oid
        for fr in cs.FRAMINGS:
            cards = cs.citation_cards(kind, obj, refs, fr, "PT")
            assert cards, (oid, fr)
            for c in cards:
                assert c["why"] and c["how"] and c["applicability"] and c["document"] and c["url"].startswith("https://"), (oid, c["ref"])
                assert not cs.FORBIDDEN_WORDING.search(c["why"] + c["how"]), (oid, c["ref"])
    rule = next(o for k, o, _ in objs.values() if o.get("id") == "cs-lin-024")
    home = {c["label"]: c for c in cs.citation_cards("rule", rule, rule["refs"], "home", "PT")}
    biz = {c["label"]: c for c in cs.citation_cards("rule", rule, rule["refs"], "business", "PT")}
    assert home["NIS2 Art. 23(4)(a)"]["level"] == "context" and biz["NIS2 Art. 23(4)(a)"]["level"] == "conditional"
    assert "RJC (DL 125/2025) Art. 42(1)" in home and home["GDPR Art. 33(1)"]["level"] == "context"
    assert "24-hour early-warning clock" in home["NIS2 Art. 23(4)(a)"]["why"]             # the hand-written reason


def test_hand_written_reasons_name_real_provisions():
    notes = cs.load_citations([os.path.join(ROOT, "rules", "learn", "citations.json")])
    assert len(notes["by_ref"]) >= 25 and cs.citation_problems(notes, json.loads(read("rules/references.json"))["refs"]) == []
    bad = {"by_ref": {"XX-1": "ok", "CSF-DE.CM-09": "It is fully compliant."},
           "citations": {"cs-lin-001": {"CSF-DE.CM-09": {"why": "w"}}}}
    probs = cs.citation_problems(bad, TABLE["refs"])
    assert any("XX-1" in p for p in probs) and any("claims compliance" in p for p in probs)
    assert any("needs both" in p for p in probs)
    for rule in json.loads(read("rules/sigma_rules.json")):                # every provision a rule cites has a reason
        assert all(r in notes["by_ref"] for r in rule["refs"]), rule["id"]


def claims(text):
    """Compliance claims not negated just before (e.g. 'not a statement of compliance' is fine)."""
    out = []
    for m in cs.FORBIDDEN_WORDING.finditer(text):
        before = text[max(0, m.start() - 40):m.start()].lower()
        if not re.search(r"\b(not|never|no|nor|without)\b|n't", before):
            out.append(text[max(0, m.start() - 40):m.end() + 20])
    return out


def test_no_compliance_claims_anywhere():
    paths = ["linux/cybershield_linux.py", "README.md", "CHANGELOG.md"] + [
        os.path.join("rules", "learn", f) for f in os.listdir(os.path.join(ROOT, "rules", "learn"))] + ["rules/references.json"]
    for p in paths:
        text = re.sub(r"FORBIDDEN_WORDING = re\.compile\(.*?re\.I\)", "", read(p), flags=re.S)   # the pattern itself
        assert claims(text) == [], p
    assert claims("This is compliant with ISO.") and not claims("it is not a statement that anyone is compliant")


def test_assistant_keeps_only_verified_references():
    src = [("S1", "Standards", "ISO/IEC 27001:2022 A.8.13 — Information backup\nNIS2 Art. 23(4)(a) — x\nCIS Controls v8.1 11.2 — y\n"
                               "NIST CSF 2.0 PR.DS-11 — z\nGDPR Art. 2(2)(c) — w")]
    text, n = cs.sanitize_references("Per ISO 27001 A.8.13 [S1] and NIS2, keep backups (CIS 11.2, NIST CSF PR.DS-11).", src)
    assert n == 0 and "ISO 27001 A.8.13" in text
    text, n = cs.sanitize_references("ISO/IEC 27001:2022 A.8.1, GDPR Art. 32 and CIS 4.1 also apply.", src)
    assert n == 3 and "A.8.1," not in text and "reference removed" in text
    assert "never say that anything complies" in cs.ASSISTANT_SYSTEM


def test_assistant_sources_carry_the_citation_cards():
    data = cs.load_controls()
    results = [(c, "FAIL", "test") for c in data["controls"]]
    src = cs.assistant_sources({"vault_log": "/nonexistent/a.log"}, "CTL-BACKUP", results=results, profile={}, data=data, alerts=[])
    std = next(t for _, title, t in src if title.startswith("Standards and laws behind CTL-BACKUP"))
    assert "For you:" in std and "Why:" in std and "How:" in std
    alert = {"id": "cs-lin-019", "title": "System Log Deleted", "cvss": 8.6, "timestamp": "t", "entry_digest": "ab" * 32, "details": "x"}
    src = cs.assistant_sources({"vault_log": "/nonexistent/a.log"}, alert=alert, results=results, profile={}, data=data)
    assert any(title.startswith("Standards and laws behind rule cs-lin-019") for _, title, _ in src)


def test_cite_and_framing(tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "risk_profile_path", lambda user=None: str(tmp_path / "p.json"))
    ok, text = cs.cite_text("CTL-BACKUP")
    assert ok and "Framing: home" in text and "For you: good practice" in text and cs.NOT_COMPLIANCE in text
    assert cs.set_framing("nis2")[0] and cs.framing() == "nis2"
    ok, text = cs.cite_text("cs-lin-019", "PT")
    assert ok and "For you: mandatory" in text and "RJC" in text
    assert not cs.set_framing("company")[0] and not cs.cite_text("NOPE-1")[0]


def test_findings_have_one_shape():
    data = cs.load_controls()
    ctl = data["controls"][0]
    results = [(ctl, "FAIL", "no evidence")] + [(c, "PASS", "ok") for c in data["controls"][1:]]
    alert = {"id": "cs-lin-019", "title": "System Log Deleted", "cvss": 8.6, "timestamp": "2026-12-14 10:00:00",
             "entry_digest": "cd" * 32, "details": "rm /var/log/auth.log", "mitre": "T1685.006"}
    items = cs.findings({}, results=results, alerts=[alert, dict(alert, entry_digest="ef" * 32)],
                        states={"ef" * 32: {"state": "closed"}}, fr="home")
    assert [f["kind"] for f in items] == ["control", "alert"]
    for f in items:
        assert f["schema"] == "cybershield.finding/1" and f["citations"] and set(f) >= {"id", "title", "status", "refs", "when"}
    assert items[1]["id"] == "cd" * 8 and items[1]["rule"] == "cs-lin-019"
    json.dumps(items)                                                    # serialisable for --findings --json


def test_subcommands_are_the_same_as_their_flags():
    assert cs.expand_subcommand(["risk", "fair", "RSK-THEFT"]) == ["--fair", "RSK-THEFT"]
    assert cs.expand_subcommand(["cite", "CTL-UPS"]) == ["--cite", "CTL-UPS"]
    assert cs.expand_subcommand(["--list", "5"]) == ["--list", "5"] and cs.expand_subcommand([]) == []
    src = read("linux/cybershield_linux.py")
    for flags in cs.SUBCOMMANDS.values():
        assert f'add_argument("{flags[0]}"' in src, flags
    assert "cybershield risk fair" in cs.subcommands_text()


def test_content_version_needs_this_engine():
    meta = json.loads(read("rules/content.json"))
    assert meta["content_version"] >= "2026.12.14.1" and cs._version_tuple(meta["engine_min"]) >= cs._version_tuple("5.5.2")
    assert "citations.json" in cs.CONTENT_NAMES
    for f in ("tools/content_pack.py", "tools/build_linux_installer.sh", "linux/install-linux.sh"):
        assert "citations.json" in read(f), f


def test_generated_docs_match_the_code():
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import gen_docs
    assert gen_docs.main(["--check"]) == 0
    caps = read("docs/CAPABILITIES.md")
    assert "Windows is a preview" in caps and "| Detection rules (Sigma, compiled) |" in caps
    assert "docs/CAPABILITIES.md" in read("README.md") and "Windows is a preview" in read("README.md")


def test_architecture_is_current():
    arch = read("docs/ARCHITECTURE.md")
    major_minor = ".".join(cs.__version__.split(".")[:2])
    assert arch.startswith(f"# CyberShield DFIR v{major_minor} ")
    for word in ("STRIDE", "ADR-1", "Local assistant", "Citations", "cybershield.finding/1", "LICENSE-ATTACK.txt"):
        assert word in arch, word
    assert not re.match(r"# .*v\d+\.\d+", read("README.md").splitlines()[0])     # no stale version in the title
