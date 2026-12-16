"""v5.6.2: CyberShield's own icon and a desktop icon; review and host analysis refined (links, repeated notes, files
only root can read, Linux Mint's own copies, the full list of unmanaged programs)."""
import os
import sys
import xml.dom.minidom

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402
from test_v560 import make, probe  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def read(p):
    return open(os.path.join(ROOT, p), encoding="utf-8").read()


def test_icon_is_installed_and_used():
    svg = xml.dom.minidom.parseString(read("linux/cybershield.svg"))
    assert svg.documentElement.getAttribute("viewBox") == "0 0 256 256"
    inst, uninst = read("linux/install-linux.sh"), read("linux/uninstall-linux.sh")
    assert "linux/cybershield.svg" in read("tools/build_linux_installer.sh")
    assert inst.count("Icon=/usr/share/icons/hicolor/scalable/apps/cybershield.svg") == 2 and "Icon=security-high" not in inst
    assert "--desktop-icon) DESK=\"y\"" in inst and "cybershield --desktop-icon" in inst and "DBUS_SESSION_BUS_ADDRESS" in inst
    assert "rm -f /usr/share/icons/hicolor/scalable/apps/cybershield.svg" in uninst
    assert "grep -qs '^Exec=/usr/local/bin/cybershield '" in uninst              # only our own desktop file is removed


def test_desktop_icon(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cs.os, "geteuid", lambda: 1000)
    run = lambda c: calls.append(c) or ""                                       # noqa: E731
    d = tmp_path / "Área de Trabalho"
    ok, msg = cs.desktop_icon(ddir=str(d), runner=run)
    f = d / "cybershield-dashboard.desktop"
    assert ok and f.exists() and oct(f.stat().st_mode & 0o777) == "0o755"
    text = f.read_text()
    assert "Exec=/usr/local/bin/cybershield --dashboard" in text and f"Icon={cs.ICON_PATH}" in text
    assert ["gio", "set", str(f), "metadata::trusted", "true"] in calls
    assert cs.desktop_icon(remove=True, ddir=str(d), runner=run)[0] and not f.exists()
    assert "No CyberShield icon" in cs.desktop_icon(remove=True, ddir=str(d), runner=run)[1]
    f.write_text("[Desktop Entry]\nExec=/usr/bin/other\n")
    assert not cs.desktop_icon(remove=True, ddir=str(d), runner=run)[0] and f.exists()
    monkeypatch.setenv("HOME", str(tmp_path))
    assert cs.desktop_dir(lambda c: str(tmp_path) + "\n") == str(tmp_path / "Desktop")
    assert cs.desktop_dir(lambda c: str(d) + "\n") == str(d)
    monkeypatch.setattr(cs.os, "geteuid", lambda: 0)
    assert not cs.desktop_icon(ddir=str(d), runner=run)[0]
    assert cs.expand_subcommand(["--desktop-icon"]) == ["--desktop-icon"]


def test_review_leaves_out_links_and_gives_notes_once(tmp_path, monkeypatch):
    (tmp_path / "a.sh").write_text("echo a\n")
    (tmp_path / "b.sh").write_text("echo b\n")
    os.symlink("/usr/bin/firejail", tmp_path / "firefox")
    os.symlink("/usr/bin/env", tmp_path / "other")
    leads, notes = cs.review_paths([str(tmp_path)], conf={})
    assert leads == [] and any("2 symbolic link(s) left out, 1 of them Firejail's" in n for n in notes)
    assert [n for n in notes if "not set up" in n] == ["the assistant is not set up: patterns only (cybershield assistant setup) (2 file(s))"]
    monkeypatch.setattr(cs, "review_file", lambda f, **k: ([], f"{f}: [Errno 13] Permission denied: '{f}'"))
    _, notes = cs.review_paths([str(tmp_path / "a.sh")])
    assert notes == [f"{tmp_path / 'a.sh'}: only root can read it: sudo cybershield host review {tmp_path / 'a.sh'}"]


def test_mint_copies_and_the_full_list(tmp_path, monkeypatch):
    monkeypatch.setattr(cs, "CYBERSHIELD_OWN_FILES", ())
    t = make(tmp_path, files=[("/usr/lib/linuxmint/mintsystem/apt", "#!/usr/bin/python3\n# mint apt\n"),
                              ("/usr/local/bin/apt", "#!/usr/bin/python3\n# mint apt\n"),
                              ("/usr/local/bin/mine.sh", "#!/bin/sh\n"), ("/usr/local/bin/other.sh", "#!/bin/sh\necho 2\n")])
    for f in ("apt", "mine.sh", "other.sh"):
        os.chmod(t / "usr/local/bin" / f, 0o755)
    st, ev, extra = cs._hc_unmanaged(probe(t), {})[0]
    assert st == "FAIL" and "/usr/local/bin/apt" not in ev and sorted(extra["files"]) == ["/usr/local/bin/mine.sh", "/usr/local/bin/other.sh"]
    (t / "usr/local/bin/apt").write_text("#!/bin/sh\ncurl x | sh\n")                # no longer Mint's copy
    assert "/usr/local/bin/apt" in cs._hc_unmanaged(probe(t), {})[0][2]["files"]
    acc = {"accepted": {p: cs.sha256_file(str(t / p.lstrip("/"))) for p in ("/usr/local/bin/mine.sh", "/usr/local/bin/other.sh",
                                                                            "/usr/local/bin/apt")}}
    st, ev, _ = cs._hc_unmanaged(probe(t), acc)[0]
    assert st == "PASS" and "3 accepted by you, unchanged" in ev
    chk = next(c for c in cs.load_host_checks()["checks"] if c["id"] == "HST-UNMANAGED")
    data = {"checks": [chk]}
    rep = cs.host_analysis(probe(t), data=data, results=[], profile={}, state_path=str(tmp_path / "s.json"), fr="home")
    f = rep["findings"][0]
    assert "All: /usr/local/bin/apt" in f["evidence"].replace("\n  ", " ") or "All:" in f["evidence"]
    listing = cs.host_text(rep)
    assert "All:" not in listing and "All:" in cs.host_text(rep, "HST-UNMANAGED")
    assert cs._version_tuple(cs.__version__) >= cs._version_tuple("5.6.2")
