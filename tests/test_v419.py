"""v4.19: exhibits, extra digests, RFC 3161 timestamps, signatures, peer review, supplementary reports, CASE/UCO."""
import json
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

needs_openssl = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not installed")

TSA_CNF = """[ req ]
distinguished_name = dn
prompt = no
[ dn ]
CN = CyberShield Test TSA
[ tsa ]
default_tsa = tsa1
[ tsa1 ]
dir = {d}
serial = {d}/serial
crypto_device = builtin
signer_cert = {d}/tsa.crt
certs = {d}/ca.crt
signer_key = {d}/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
[ v3_tsa ]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
[ v3_ca ]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
"""


def _run(*args, cwd=None):
    subprocess.run(["openssl"] + list(args), check=True, capture_output=True, cwd=cwd)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    """A throw-away CA, a TSA certificate and an examiner certificate, all local."""
    d = tmp_path_factory.mktemp("pki")
    (d / "tsa.cnf").write_text(TSA_CNF.format(d=d))
    (d / "serial").write_text("01\n")
    _run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(d / "ca.key"), "-out", str(d / "ca.crt"), "-days", "5",
         "-subj", "/CN=Test CA", "-extensions", "v3_ca", "-config", str(d / "tsa.cnf"))
    for name, ext in (("tsa", "v3_tsa"), ("examiner", None)):
        _run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(d / f"{name}.key"), "-out", str(d / f"{name}.csr"),
             "-subj", f"/CN={'CyberShield Test TSA' if name == 'tsa' else 'Test Examiner'}")
        args = ["x509", "-req", "-in", str(d / f"{name}.csr"), "-CA", str(d / "ca.crt"), "-CAkey", str(d / "ca.key"),
                "-CAcreateserial", "-out", str(d / f"{name}.crt"), "-days", "5"]
        if ext:
            args += ["-extfile", str(d / "tsa.cnf"), "-extensions", ext]
        _run(*args)
    return d


def local_tsa(pki):
    def post(url, query):
        q = pki / "q.tsq"
        q.write_bytes(query)
        _run("ts", "-reply", "-queryfile", str(q), "-config", str(pki / "tsa.cnf"), "-section", "tsa1", "-out", str(pki / "r.tsr"))
        return (pki / "r.tsr").read_bytes()
    return post


@pytest.fixture
def report(tmp_path):
    p = tmp_path / "REPORT-1.pdf"
    p.write_bytes(b"%PDF-1.4 test report\n")
    return p


def test_exhibits_and_extra_digests(tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "run_safe", lambda cmd, *a, **k: "line\n")
    acq = cs.Acquisition(str(tmp_path), "mint@oem", cs.extra_hashes({"extra_hashes": ["SHA-1", "md5", "sha512"]}))
    acq.take("volatile_processes.txt", ["ps", "auxww"])
    acq.take("other.txt", ["true"], description="Something else")
    r1, r2 = acq.rows
    assert (r1["exhibit"], r2["exhibit"]) == ("EX-01", "EX-02") and r1["description"].startswith("Running processes")
    assert r1["md5"] == "c9ac7f5d1a1d0c0a5e6b4d5bb8e1f3b4"[:0] + cs.file_digest(str(tmp_path / "volatile_processes.txt"), "md5")
    assert len(r1["sha1"]) == 40 and "sha512" not in r1
    for algo in ("sha256", "md5", "sha1"):
        assert (tmp_path / f"ACQUISITION.{algo}").read_text().count("\n") == 2
    head = (tmp_path / "ACQUISITION.log").read_text().splitlines()[0]
    assert head.startswith("# CyberShield DFIR acquisition log | exhibit") and head.endswith("md5\tsha1\tsource\ttool\ttool_sha256\tstored_on\tstarted_utc")
    t = cs.REPORT_TEXT["EN"]
    assert "SHA-256 is the reference digest. MD5 and SHA-1 are" in cs.hash_note(t, ("md5", "sha1"))
    assert "SHA-1 is" in cs.hash_note(t, ("sha1",)) and cs.hash_note(t, ()) == ""
    assert cs.exhibit_span(acq.rows) == "EX-01 to EX-02" and cs.extra_hashes({}) == ()


@needs_openssl
def test_rfc3161_timestamp_round_trip(pki, report, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    cfg = {"tsa_url": "https://tsa.example/tsr", "tsa_ca_file": str(pki / "ca.crt")}
    ok, msg = cs.timestamp_report(str(report), cfg, post=local_tsa(pki))
    assert ok and "timestamped by tsa.example" in msg and (report.parent / "REPORT-1.pdf.tsr").exists()
    info = cs.tsa_reply_info(str(report) + ".tsr")
    assert info["status"].startswith("Granted") and info["imprint"] == cs.sha256_file(str(report)) and "GMT" in info["time"]
    ok, lines = cs.verify_timestamp(str(report), cfg)
    assert ok and "covers this file" in lines[0] and lines[1].endswith("OK")
    ok, lines = cs.verify_timestamp(str(report), {})                       # a private CA is not in the system store
    assert ok and "not in the system trust store" in lines[1] and "--tsa-ca" in lines[1]
    report.write_bytes(b"%PDF-1.4 edited\n")                                  # any change breaks the token
    ok, lines = cs.verify_timestamp(str(report), cfg)
    assert ok is False and "MISMATCH" in lines[0]


def test_timestamp_needs_a_tsa_and_survives_being_offline(report):
    ok, msg = cs.timestamp_report(str(report), {})
    assert not ok and "--tsa" in msg
    def offline(url, query):
        raise OSError("Network is unreachable")
    ok, msg = cs.timestamp_report(str(report), {"tsa_url": "https://tsa.example/tsr"}, post=offline)
    assert not ok and "Later: cybershield --timestamp-report" in msg and not os.path.exists(str(report) + ".tsr")
    assert cs.verify_timestamp(str(report), {})[0] is None


@needs_openssl
def test_token_for_another_file_is_refused(pki, report, tmp_path):
    other = tmp_path / "other.pdf"
    other.write_bytes(b"something else")
    answer = local_tsa(pki)(None, cs.tsa_query(str(other)))
    ok, msg = cs.timestamp_report(str(report), {"tsa_url": "https://tsa.example/tsr"}, post=lambda u, q: answer)
    assert not ok and "MISMATCH" in msg


@needs_openssl
def test_detached_signature(pki, report, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    ok, msg = cs.sign_report(str(report), str(pki / "examiner.crt"), str(pki / "examiner.key"))
    assert ok and "Test Examiner" in msg and (report.parent / "REPORT-1.pdf.p7s").exists()
    ok, lines = cs.verify_signature(str(report), {"sign_ca_file": str(pki / "ca.crt")})
    assert ok and "matches this file" in lines[0] and "Test Examiner" in lines[0]
    ok, lines = cs.verify_signature(str(report), {})
    assert ok and "not checked against a CA" in lines[1]
    report.write_bytes(b"%PDF-1.4 tampered\n")
    assert cs.verify_signature(str(report), {})[0] is False
    assert cs.sign_report(str(report), "/nope.crt", str(pki / "examiner.key"))[0] is False


def _model_files(path, examiner="mint"):
    model = {"examiner": examiner, "report_id": "REPORT-1", "case_id": "CASE-x", "kind": "incident", "title": "T",
             "version": "1 (original)", "generated": "2026-12-08T10:00:00.000Z", "t_start": "2026-12-08T09:59:00.000Z",
             "t_end": "2026-12-08T09:59:01.000Z", "timeline": [["2026-12-08T09:59:00.000Z", "Acquisition started"]],
             "doc_control": [["Report ID / version", "REPORT-1"], ["Version", "1 (original)"], ["Date (UTC)", "x"]],
             "acquisition": [{"exhibit": "EX-01", "file": "a.txt", "description": "A", "bytes": 3, "sha256": "ab" * 32,
                              "md5": "cd" * 16}]}
    cs.save_report_model(model, str(path))
    return model


def test_review_is_recorded_with_the_exact_file(report, tmp_path, monkeypatch):
    cfg = {"vault_log": str(tmp_path / "vault" / "cybershield-audit.log")}
    os.makedirs(tmp_path / "vault")
    _model_files(report, examiner="mint")
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert "needs root" in cs.review_report(str(report), cfg, "agreed")[1]
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cs.review_report(str(report), cfg, "approved")[0] is False                 # only the defined outcomes
    ok, msg = cs.review_report(str(report), cfg, "agreed-with-comments", "Timeline checked", reviewer="mint")
    assert ok and "self-check, not an independent peer review" in msg
    ok, msg = cs.review_report(str(report), cfg, "agreed", reviewer="ana")
    assert ok and "self-check" not in msg
    rec = cs.report_records(cfg, "REPORT-1.pdf")
    assert [r[1:3] for r in rec["reviewed"]] == [("mint", "agreed-with-comments"), ("ana", "agreed")]
    assert rec["reviewed"][0][0] == cs.sha256_file(str(report)) and rec["reviewed"][0][3] == "Timeline checked"
    code, text = cs.verify_report(str(report), cfg)
    assert "Review: agreed by ana (this file)" in text


def test_supplementary_report_never_changes_the_original(report, tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    cfg = {"vault_log": str(tmp_path / "vault" / "cybershield-audit.log")}
    os.makedirs(tmp_path / "vault")
    _model_files(report)
    original = report.read_bytes()
    cs.review_report(str(report), cfg, "disagreed", "Section E misses the sudo log of the same minute | x " * 3, reviewer="ana-maria.reviewer")
    rendered = {}
    monkeypatch.setattr(cs, "_has_reportlab", lambda: False)

    def fake_render(model, path):
        rendered["model"] = model
        open(path, "w").write("supplement")
        return path
    monkeypatch.setattr(cs, "render_report_text", fake_render)
    assert cs.supplementary_report(str(report), cfg, "")[0] is False
    ok, msg = cs.supplementary_report(str(report), cfg, "Adds the sudo log requested by the reviewer")
    new = tmp_path / "REPORT-1-S1.txt"
    assert ok and new.exists() and report.read_bytes() == original and "original is unchanged" in msg
    m = rendered["model"]
    sup = dict(m["supplement"])
    assert m["report_id"] == "REPORT-1-S1" and m["version"].startswith("2 (supplementary to REPORT-1")
    assert cs.sha256_file(str(report)) in sup["Supplements"] and sup["Peer reviews recorded in the vault"].startswith("ana-maria.reviewer: disagreed")
    assert sup["Peer reviews recorded in the vault"].count("same minute") == 3 and "|" not in sup["Peer reviews recorded in the vault"]
    assert dict(m["doc_control"])["Version"] == m["version"] and (tmp_path / "REPORT-1-S1.txt.sha256").exists()
    assert (tmp_path / "REPORT-1-S1.txt.case.jsonld").exists()
    assert cs.supplementary_report(str(report), cfg, "Second addition")[1].startswith("Supplementary report written: " + str(tmp_path / "REPORT-1-S2.txt"))


def test_case_uco_export(report):
    model = _model_files(report)
    doc = cs.case_export(model, str(report))
    graph = doc["@graph"]
    types = {o["@type"] for o in graph}
    assert {"case-investigation:Investigation", "case-investigation:InvestigativeAction", "case-investigation:ProvenanceRecord",
            "uco-observable:File", "uco-tool:ConfiguredTool", "uco-identity:Person"} <= types
    prov = next(o for o in graph if o.get("case-investigation:exhibitNumber") == "EX-01")
    f = next(o for o in graph if o["@id"] == prov["uco-core:object"][0]["@id"])
    hashes = f["uco-core:hasFacet"][1]["uco-observable:hash"]
    assert [h["uco-types:hashMethod"]["@value"] for h in hashes] == ["SHA256", "MD5"]
    assert hashes[0]["uco-types:hashValue"] == {"@type": "xsd:hexBinary", "@value": "ab" * 32}
    ids = {o["@id"] for o in graph}
    refs = [r["@id"] for o in graph for k, v in o.items() if isinstance(v, list) for r in v if isinstance(r, dict) and "@id" in r
            and k.startswith(("uco-core:object", "uco-action:result"))]
    assert set(refs) <= ids                                                         # every link points inside the graph
    json.dumps(doc)


def test_reports_overview_and_guide(tmp_path, monkeypatch):
    cfg = {"evidence_dir": str(tmp_path), "vault_log": str(tmp_path / "nope" / "a.log")}
    assert "No reports yet" in cs.reports_overview(cfg)
    d = tmp_path / cs.REPORTS_DIR
    d.mkdir()
    (d / "R-1.pdf").write_bytes(b"x")
    cs.write_report_digest(str(d / "R-1.pdf"))
    (d / "R-1.pdf.tsr").write_bytes(b"t")
    legacy = tmp_path / "Relatorios-SOC"
    legacy.mkdir()
    (legacy / "OLD.pdf").write_bytes(b"y")
    text = cs.reports_overview(cfg)
    assert "R-1.pdf" in text and "OLD.pdf" in text and "digest yes" in text and "tsa yes" in text
    guide = cs.report_guide_text("PT")
    for section in ("A. REQUEST", "D. EXHIBITS", "I. REPORT INTEGRITY", "L. REFERENCES", "FILES NEXT TO THE REPORT"):
        assert section in guide
    assert "sha256sum -c ACQUISITION.sha256" in guide and "not part of the evidence" in guide


@needs_openssl
def test_refused_timestamp_is_explained_and_not_kept(pki, report, tmp_path):
    """FreeTSA answered this way on 2026-12-08: a valid reply with status Rejected and the reason in the text."""
    cnf = (pki / "tsa.cnf").read_text().replace(f"serial = {pki}/serial", f"serial = {tmp_path}/missing/serial")
    (tmp_path / "broken.cnf").write_text(cnf)
    (tmp_path / "missing").mkdir()
    (tmp_path / "missing" / "serial").write_text("not-hex\n")            # same reply as FreeTSA gave

    def refusing(url, query):
        (tmp_path / "q.tsq").write_bytes(query)
        subprocess.run(["openssl", "ts", "-reply", "-queryfile", str(tmp_path / "q.tsq"), "-config", str(tmp_path / "broken.cnf"),
                        "-section", "tsa1", "-out", str(tmp_path / "r.tsr")], capture_output=True)       # openssl exits 1 but writes the refusal
        return (tmp_path / "r.tsr").read_bytes()
    ok, msg = cs.timestamp_report(str(report), {"tsa_url": "https://freetsa.org/tsr"}, post=refusing)
    assert not ok and "Rejected" in msg and "serial number" in msg and "The report is unchanged" in msg
    assert not os.path.exists(str(report) + ".tsr") and not os.path.exists(str(report) + ".tsr.part")


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root to change owners")
def test_files_root_adds_belong_to_the_report_owner(pki, report, tmp_path):
    import pwd
    nobody = pwd.getpwnam("nobody")
    os.chown(report, nobody.pw_uid, nobody.pw_gid)
    os.chmod(report, 0o640)
    ok, _ = cs.timestamp_report(str(report), {"tsa_url": "https://tsa.example/tsr"}, post=local_tsa(pki), record=False)
    st = os.stat(str(report) + ".tsr")
    assert ok and (st.st_uid, st.st_gid) == (nobody.pw_uid, nobody.pw_gid) and st.st_mode & 0o777 == 0o640


def test_disclaimer_is_shown_and_its_version_recorded(tmp_path, monkeypatch):
    text = cs.disclaimer_text()
    for must in ("MIT License", "AS IS", "no responsibility or liability", "misuse", "own risk", "authorised to test",
                 "TAL COMO ESTÁ", "não assume qualquer responsabilidade"):
        assert must in text, must
    assert "cybershield --disclaimer" in cs.DISCLAIMER_SUMMARY and "no responsibility" in cs.REPORT_TEXT["EN"]["disclaimer"]
    cfg = {"vault_log": str(tmp_path / "v" / "a.log")}
    os.makedirs(tmp_path / "v")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert cs.record_acceptance(cfg, "mint (typed YES)")[0]
    line = open(cfg["vault_log"]).read()
    assert f"DISCLAIMER.md SHA256:{cs.sha256_file(cs.disclaimer_file())}" in line


@needs_openssl
def test_tsa_without_name_shows_its_signer(pki, report, tmp_path):
    """DigiCert leaves the TSA name empty ('unspecified'); the report then names the certificate that signed."""
    (tmp_path / "noname.cnf").write_text((pki / "tsa.cnf").read_text().replace("tsa_name = yes", "tsa_name = no"))

    def post(url, query):
        (tmp_path / "q.tsq").write_bytes(query)
        _run("ts", "-reply", "-queryfile", str(tmp_path / "q.tsq"), "-config", str(tmp_path / "noname.cnf"), "-section", "tsa1",
             "-out", str(tmp_path / "r.tsr"))
        return (tmp_path / "r.tsr").read_bytes()
    ok, _ = cs.timestamp_report(str(report), {"tsa_url": "http://timestamp.example"}, post=post, record=False)
    assert ok and cs.tsa_reply_info(str(report) + ".tsr")["tsa"] == "signed by CyberShield Test TSA"
