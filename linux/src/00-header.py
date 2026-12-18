#!/usr/bin/env python3
"""
CyberShield DFIR — Detection daemon, tamper-evident audit vault and DFIR triage console (Linux)
License: MIT | Purpose: Educational & lab use only (provided as-is, no warranties or liability)

Usage (the installer creates the `cybershield` wrapper):
  sudo cybershield --daemon      run the detection daemon (started by systemd)
  sudo cybershield --verify      verify the audit vault (needs the root-only HMAC key)
  cybershield --list [N]         list the N most recent queued alerts
  cybershield --triage [N]       open the triage console for the N-th most recent alert (run as a normal user)
  cybershield --demo             open the console with a sample alert (nothing is written to the vault)
  sudo cybershield --block IP    block a public IPv4/IPv6 address with UFW and record it in the vault
  cybershield --notify           desktop notifications for new alerts (started automatically at login);
                                 the console opens by itself for scores >= auto_open_min_cvss (default 7.5)
"""
import argparse
import errno
import gc
import getpass
import random
import math
import calendar
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict, deque
from datetime import datetime, time as _dtime, timedelta, timezone

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None

__version__ = "6.5.1"

CONFIG_FILE = os.environ.get("CYBERSHIELD_CONFIG", "/etc/cybershield/config.json")
VAULT_DIR = "/var/lib/cybershield-vault"
VAULT_LOG = os.path.join(VAULT_DIR, "cybershield-audit.log")
GENESIS = "0" * 64
HERE = os.path.dirname(os.path.abspath(__file__))
RULE_PATHS = ["/etc/cybershield/sigma_rules.json", os.path.join(os.path.dirname(HERE), "rules", "sigma_rules.json")]
ATTACK_DESIGNATION = "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
REFERENCE_PATHS = ["/etc/cybershield/references.json", os.path.join(os.path.dirname(HERE), "rules", "references.json")]
JURISDICTIONS = ("EU", "PT")
LEARN_PATHS = ["/etc/cybershield/learn.json", os.path.join(os.path.dirname(HERE), "rules", "learn", "linux.json")]
GROUPS_PATHS = ["/etc/cybershield/attack_groups.json",
                os.path.join(os.path.dirname(HERE), "integrations", "attack", "attack_groups.json")]
LAYER_PATHS = ["/etc/cybershield/attack_layer.json",
               os.path.join(os.path.dirname(HERE), "integrations", "attack", "cybershield_layer.json")]
SIGMA_PATHS = RULE_PATHS  # backwards-compatible name
DEFAULT_AUTO_OPEN = 7.5
MAX_READ = 1024 * 1024
MAX_PARTIAL = 64 * 1024


def utc_stamp(fmt="%Y-%m-%dT%H:%M:%SZ"):
    return datetime.now(timezone.utc).strftime(fmt)


def warn(msg):
    print(f"[cybershield] {msg}", file=sys.stderr, flush=True)


def sanitize_field(val, max_len=240):
    """Single-line, pipe-free text so a log line cannot forge vault entries (CRLF / log injection)."""
    clean = str(val).encode("utf-8", errors="replace").decode("utf-8")
    return re.sub(r"[\r\n\x00-\x1f\x7f|]", " ", clean).strip()[:max_len]


def _x(text):
    """Escape text for ReportLab paragraphs."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
