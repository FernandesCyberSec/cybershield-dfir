"""v5.7.1: each acquisition is timestamped and sealed the moment it ends, before any report: the manifest of exhibit
hashes gets an RFC 3161 token from an independent authority (a second one if the first is down) and, as root, its
digest goes into the chained vault with the state of the clock (RFC 3227 §2.1; ISO/IEC 27037:2012)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402
from tests import test_v419 as v419  # noqa: E402

local_tsa, needs_openssl = v419.local_tsa, v419.needs_openssl
pki = v419.pki                        # the same local timestamp authority as the v4.19 tests


def acquired(tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "run_safe", lambda cmd, *a, **k: "line\n")
    master = tmp_path / "01_IMMUTABLE_MASTER"
    master.mkdir()
    cs.capture_volatile(str(master), cs.Acquisition(str(master), "mint@oem"))
    return master


@needs_openssl
def test_the_manifest_is_timestamped_and_sealed_at_once(tmp_path, monkeypatch, pki):
    master = acquired(tmp_path, monkeypatch)
    cfg = {"vault_log": str(tmp_path / "vault" / "audit.log"), "tsa_url": "https://tsa.example/tsr"}
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    notes = cs.seal_acquisition(str(master), cfg, "CASE-cs-lin-019-1", "yes", post=local_tsa(pki))
    man = str(master / "ACQUISITION.sha256")
    info = cs.tsa_reply_info(man + ".tsr")
    assert info["status"].startswith("Granted") and info["imprint"] == cs.sha256_file(man)
    vault = open(cfg["vault_log"]).read()
    n = len(open(man).read().splitlines())                                       # one row per exhibit
    assert n >= 10 and f"Acquisition sealed: CASE-cs-lin-019-1 SHA256:{cs.sha256_file(man)} EXHIBITS:{n} CLOCK_NTP:yes TSA:tsa.example" in vault
    assert cs.check_vault(cfg)[0] == 0 and any("sealed in the vault" in n for n in notes)


@needs_openssl
def test_a_second_authority_is_used_when_the_first_is_down(tmp_path, monkeypatch, pki):
    master = acquired(tmp_path, monkeypatch)
    good = local_tsa(pki)

    def post(url, query):
        if "down" in url:
            raise OSError("connection refused")
        return good(url, query)
    cfg = {"tsa_url": "https://down.example/tsr https://tsa.example/tsr"}
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    notes = cs.seal_acquisition(str(master), cfg, "CASE-x", post=post)
    assert "timestamped by tsa.example" in notes[0] and "down.example failed" in notes[0]
    assert "sealed with the report" in notes[1]


def test_without_an_authority_it_says_the_times_are_the_computers(tmp_path, monkeypatch):
    master = acquired(tmp_path, monkeypatch)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    notes = cs.seal_acquisition(str(master), {}, "CASE-x")
    assert "this computer's clock only" in notes[0] and not os.path.exists(str(master / "ACQUISITION.sha256.tsr"))
    assert cs.tsa_urls({"tsa_url": "https://a/tsr, http://b/tsr  ftp://c"}) == ["https://a/tsr", "http://b/tsr"]
