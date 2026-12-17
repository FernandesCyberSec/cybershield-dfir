"""Shared test settings. Tests run as root in CI and in the release checks: a real 'chattr +a' or '+i' there leaves files
that pytest can no longer remove. Every call without an explicit runner is a no-op that reports success; tests that check
the attribute pass their own runner."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from linux import cybershield_linux as cs  # noqa: E402

_real_chattr = cs._chattr


@pytest.fixture(autouse=True)
def no_real_chattr(monkeypatch):
    monkeypatch.setattr(cs, "_chattr", lambda flag, path, runner=None: True if runner is None else _real_chattr(flag, path, runner))
