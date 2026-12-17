#!/usr/bin/env bash
# CyberShield DFIR — Linux installer (the version is read from the engine)
# License: MIT | Educational & lab use only (no warranties)
#
# Interactive:      sudo bash linux/install-linux.sh
# Non-interactive:  sudo bash linux/install-linux.sh --yes --profile PROD --net-dir /mnt/nas/cs --add-user alice \
#                                                    [--no-notify] [--auto-open 7.5|off] [--no-honeytokens] [--no-canaries]
#                   report fields (optional, kept across reinstalls): --org "Name" --legal-basis "..." --examiner-role "..."
#                                                    --requester "Name" --retention "..."
#                   legal references (kept across reinstalls): --jurisdiction EU|PT  (PT adds Decree-Law 125/2025 and Law 58/2019)
#                   reports (kept across reinstalls): --tsa URL[,URL2] (RFC 3161, tried in order, e.g. http://timestamp.digicert.com,https://freetsa.org/tsr) --tsa-ca FILE
#                                                     --extra-hashes md5,sha1 (besides SHA-256, to compare with other tools)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ENGINE_SRC="$SCRIPT_DIR/cybershield_linux.py"
CS_VERSION="$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$ENGINE_SRC" | head -1)"
RULES_SRC="$REPO_ROOT/rules/sigma_rules.json"

LIB_DIR=/usr/local/lib/cybershield
ETC_DIR=/etc/cybershield
VAULT_DIR=/var/lib/cybershield-vault
VAULT_LOG="$VAULT_DIR/cybershield-audit.log"
KEY_FILE="$VAULT_DIR/.vault.key"
UNIT=/etc/systemd/system/cybershield-dfir.service
AUTOSTART=/etc/xdg/autostart/cybershield-notify.desktop
GROUP=cybershield

if [ "$(id -u)" -ne 0 ]; then
    exec sudo bash "$0" "$@"
fi

REP_ORG="" REP_LEGAL="" REP_ROLE="" REP_REQ="" REP_RET="" JURIS="" TSA_URL="" TSA_CA="" XHASH=""
ASSUME_YES=0 NOTIFY="" HONEY="" CANARY="" DESK="" AUTO_OPEN="" LANG_SEL="" PROF_SEL="" NET_DIR="" NET_DIR_SET=0 ADD_USER="${SUDO_USER:-}" ADD_USER_SET=0
while [ $# -gt 0 ]; do
    case "$1" in
        --yes|-y)   ASSUME_YES=1 ;;
        --lang)     LANG_SEL="${2:-}"; shift ;;   # accepted for older scripts; ignored (international English only)
        --profile)  PROF_SEL="${2:-}"; shift ;;
        --net-dir)  NET_DIR="${2:-}"; NET_DIR_SET=1; shift ;;
        --add-user) ADD_USER="${2:-}"; ADD_USER_SET=1; shift ;;
        --no-notify) NOTIFY="n" ;;
        --honeytokens) HONEY="y" ;;
        --no-honeytokens) HONEY="n" ;;
        --canaries) CANARY="y" ;;
        --no-canaries) CANARY="n" ;;
        --desktop-icon) DESK="y" ;;
        --no-desktop-icon) DESK="n" ;;
        --auto-open) AUTO_OPEN="${2:-}"; shift ;;
        --org)       REP_ORG="${2:-}"; shift ;;
        --legal-basis) REP_LEGAL="${2:-}"; shift ;;
        --examiner-role) REP_ROLE="${2:-}"; shift ;;
        --requester) REP_REQ="${2:-}"; shift ;;
        --retention) REP_RET="${2:-}"; shift ;;
        --jurisdiction) JURIS="${2:-}"; shift ;;
        --tsa) TSA_URL="${2:-}"; shift ;;
        --tsa-ca) TSA_CA="${2:-}"; shift ;;
        --extra-hashes) XHASH="${2:-}"; shift ;;
        -h|--help)  sed -n '2,9p' "$0"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

for f in "$ENGINE_SRC" "$RULES_SRC"; do
    [ -f "$f" ] || { echo "[ERROR] Missing $f — run this script from a full copy of the repository." >&2; exit 1; }
done
command -v python3 >/dev/null || { echo "[ERROR] python3 is required." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "[ERROR] systemd is required." >&2; exit 1; }
python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$RULES_SRC" || { echo "[ERROR] rules file is not valid JSON." >&2; exit 1; }

valid_score() { # 0, 6, 6.5, 10 (one decimal, at most 10)
    [[ "$1" =~ ^([0-9]|10)(\.[0-9])?$ ]] && python3 -c 'import sys; sys.exit(0 if float(sys.argv[1]) <= 10 else 1)' "$1"
}

ask() { # ask VAR "prompt" default
    local __v
    if [ "$ASSUME_YES" -eq 1 ]; then __v="$3"; else read -r -p "$2" __v; __v="${__v:-$3}"; fi
    printf -v "$1" '%s' "$__v"
}

echo "=================================================================="
echo "  CyberShield DFIR v${CS_VERSION} — Installer (Linux)"
echo "  MIT License | Educational & lab use only (no warranties)"
echo "=================================================================="
cat <<'EOF_TERMS'
  Free, open-source software under the MIT License, for educational and lab use, provided "as is",
  without warranty of any kind. You use it at your own risk: the author accepts no responsibility or
  liability for any use or misuse, failure, missed detection, damage, data loss or decision based on
  it or on its reports. Use it only on systems you own or are authorised to test, and test it in a
  virtual machine first. Reports are not certified legal evidence.
  MITRE ATT&CK(R) is a registered trademark of The MITRE Corporation (see NOTICE).
EOF_TERMS
TERMS_FILE="$REPO_ROOT/DISCLAIMER.md"
[ -f "$TERMS_FILE" ] && echo "  Full text (English and Portuguese): DISCLAIMER.md; after installing: cybershield --disclaimer"
if [ "$ASSUME_YES" -ne 1 ]; then
    while :; do
        read -r -p "Type YES to accept the MIT License and this disclaimer (READ to show the full text): " ACK
        if [ "${ACK^^}" = "READ" ] && [ -f "$TERMS_FILE" ]; then
            if command -v less >/dev/null; then less "$TERMS_FILE"; else cat "$TERMS_FILE"; fi
            continue
        fi
        break
    done
    [ "${ACK^^}" = "YES" ] || exit 1
    ACCEPT_MODE="typed YES"
else
    ACCEPT_MODE="--yes option"
    echo "[INFO] --yes: the terms above are accepted by running this installer."
fi

[ -z "$LANG_SEL" ] || echo "[INFO] --lang is ignored: all text and reports are in international English."

[ -n "$PROF_SEL" ] || ask PROF_SEL "Profile [LAB = queue every alert / PROD = queue score >= 7.0 / or a minimum score 0-10] (default LAB): " "LAB"
case "${PROF_SEL^^}" in
    LAB|"") MIN_CVSS="0.0" ;;
    PROD)   MIN_CVSS="7.0" ;;
    *)
        if valid_score "$PROF_SEL"; then
            MIN_CVSS="$PROF_SEL"
        else
            echo "[ERROR] Profile must be LAB, PROD or a number between 0 and 10." >&2; exit 1
        fi ;;
esac
echo "[INFO] Alerts with score >= $MIN_CVSS will be queued for triage (all alerts are always written to the vault)."

[ "$NET_DIR_SET" -eq 1 ] || ask NET_DIR "Optional mounted network share for the off-host log mirror (blank = none): " ""
if [ -n "$NET_DIR" ]; then
    case "$NET_DIR" in
        /*) ;;
        *) echo "[ERROR] The network share path must be absolute." >&2; exit 1 ;;
    esac
    case "$NET_DIR" in
        *[[:space:][:cntrl:]\"\'\\]*) echo "[ERROR] Use a network share path without spaces, quotes or backslashes." >&2; exit 1 ;;
    esac
    [ -d "$NET_DIR" ] || echo "[WARN] $NET_DIR does not exist yet; mirroring starts once it is mounted."
fi

if [ "$ADD_USER_SET" -ne 1 ] && [ -n "$ADD_USER" ] && [ "$ASSUME_YES" -ne 1 ]; then
    read -r -p "Allow user '$ADD_USER' to open the triage console (adds them to the '$GROUP' group)? [Y/n]: " A
    [[ "${A,,}" == "n" ]] && ADD_USER=""
fi

[ -n "$NOTIFY" ] || ask NOTIFY "Show desktop notifications for new alerts (group members, at login)? [Y/n]: " "Y"
if [[ "${NOTIFY,,}" == "n" ]]; then
    AUTO_OPEN="off"
else
    [ -n "$AUTO_OPEN" ] || ask AUTO_OPEN "Open the triage console automatically for alerts with score >= (0-10, 'off' to disable) (default 7.5): " "7.5"
fi
if [[ "${AUTO_OPEN,,}" == "off" ]]; then
    AUTO_OPEN_JSON="null"
elif valid_score "$AUTO_OPEN"; then
    AUTO_OPEN_JSON="$AUTO_OPEN"
else
    echo "[ERROR] The automatic-open score must be a number between 0 and 10, or 'off'." >&2; exit 1
fi

if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    [ -n "$DESK" ] || ask DESK "Put a CyberShield icon on ${SUDO_USER}'s desktop (opens the dashboard)? [Y/n]: " "Y"
fi
[ -n "$HONEY" ] || ask HONEY "Plant decoy credential files (honeytokens) that raise an alert when something reads them? [Y/n]: " "Y"
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    [ -n "$CANARY" ] || ask CANARY "Plant canary documents (a folder '00-Archive' in your home and in Documents) that raise an alert the moment ransomware changes them? [Y/n]: " "Y"
fi

# --- files -------------------------------------------------------------------
getent group "$GROUP" >/dev/null || groupadd --system "$GROUP"
install -d -o root -g root -m 0755 "$LIB_DIR" "$ETC_DIR"
install -o root -g root -m 0755 "$ENGINE_SRC" "$LIB_DIR/cybershield_linux.py"
# Content (rules, references, teaching cards, glossary, playbooks, Academy): kept when a newer signed content pack was
# applied after this installer was built (cybershield --update-content); the engine and the rest are always updated.
content_ver() { python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1]))["content_version"])
except Exception: print("0")' "$1"; }
NEW_CONTENT="$(content_ver "$REPO_ROOT/rules/content.json")"
OLD_CONTENT="$(content_ver "$ETC_DIR/content.json")"
if [ "$(printf '%s\n%s\n' "$NEW_CONTENT" "$OLD_CONTENT" | sort -V | tail -1)" = "$OLD_CONTENT" ] && [ "$OLD_CONTENT" != "$NEW_CONTENT" ]; then
    echo "[INFO] Keeping the installed content $OLD_CONTENT (newer than this installer's $NEW_CONTENT, applied with --update-content)."
else
    install -o root -g root -m 0644 "$RULES_SRC" "$ETC_DIR/sigma_rules.json"
    for pair in learn/linux.json:learn.json references.json:references.json learn/glossary.json:glossary.json \
                learn/playbooks.json:playbooks.json learn/academy.json:academy.json learn/cases.json:cases.json learn/controls.json:controls.json learn/explanations.json:explanations.json learn/citations.json:citations.json learn/host.json:host.json content.json:content.json; do
        src="$REPO_ROOT/rules/${pair%%:*}"
        [ -f "$src" ] && install -o root -g root -m 0644 "$src" "$ETC_DIR/${pair##*:}"
    done
fi
install -o root -g root -m 0644 "$REPO_ROOT/integrations/attack/cybershield_layer.json" "$ETC_DIR/attack_layer.json"
# CyberShield's own YARA rules (MIT, technique rules): used by the quarantine and an alert's file details.
# Threat indicator feeds (v6.5): local only, never fetched; the person puts the lists there. Root-only: a feed may be
# shared under TLP:AMBER or RED.
install -d -o root -g root -m 0750 "$ETC_DIR/intel"
[ -e "$ETC_DIR/intel/README" ] || cat > "$ETC_DIR/intel/README" <<'EOF_INTEL'
Threat indicator feeds for CyberShield DFIR (nothing here is fetched or looked up online).
  *.txt   one indicator per line: IPv4/IPv6 address, domain, URL, MD5/SHA-1/SHA-256; '#' starts a comment
  *.json  a STIX 2.1 bundle; indicators whose pattern is made of equality comparisons joined by OR are used
Every line the service reads is checked against them; a match raises cs-lin-045. Status: sudo cybershield --intel
EOF_INTEL
install -d -o root -g root -m 0755 "$ETC_DIR/yara"
for y in "$REPO_ROOT"/rules/yara/*.yar; do
    [ -f "$y" ] && install -o root -g root -m 0644 "$y" "$ETC_DIR/yara/$(basename "$y")"
done
[ -f "$REPO_ROOT/DISCLAIMER.md" ] && install -o root -g root -m 0644 "$REPO_ROOT/DISCLAIMER.md" "$ETC_DIR/DISCLAIMER.md"
[ -f "$REPO_ROOT/integrations/attack/attack_groups.json" ] && install -o root -g root -m 0644 "$REPO_ROOT/integrations/attack/attack_groups.json" "$ETC_DIR/attack_groups.json"
[ -f "$REPO_ROOT/integrations/attack/LICENSE-ATTACK.txt" ] && install -o root -g root -m 0644 "$REPO_ROOT/integrations/attack/LICENSE-ATTACK.txt" "$ETC_DIR/LICENSE-ATTACK.txt"
cat > /usr/local/bin/cybershield <<'EOF_WRAP'
#!/bin/sh
exec /usr/bin/python3 /usr/local/lib/cybershield/cybershield_linux.py "$@"
EOF_WRAP
chmod 0755 /usr/local/bin/cybershield

# Vault: setgid directory so queue files stay readable by the group; key and log stay root-only.
install -d -o root -g "$GROUP" -m 2750 "$VAULT_DIR"

if [ -s "$VAULT_LOG" ] && [ ! -s "$KEY_FILE" ]; then
    LEGACY="$VAULT_DIR/cybershield-audit.legacy-$(date -u +%Y%m%dT%H%M%SZ).log"
    echo "[INFO] Archiving the pre-4.1 (unkeyed) vault to $LEGACY"
    chattr -a "$VAULT_LOG" 2>/dev/null || true
    mv "$VAULT_LOG" "$LEGACY"
    chmod 0440 "$LEGACY"
    rm -f "$VAULT_LOG.head"
fi
if [ ! -s "$KEY_FILE" ]; then
    ( umask 077; python3 -c 'import secrets; print(secrets.token_hex(32))' > "$KEY_FILE" )
fi
chown root:root "$KEY_FILE"; chmod 0600 "$KEY_FILE"

# An append-only (+a) file refuses chown/chmod even for root: lift it, fix ownership, set it again.
touch "$VAULT_LOG"
chattr -a "$VAULT_LOG" 2>/dev/null || true
chown root:root "$VAULT_LOG"; chmod 0600 "$VAULT_LOG"
chattr +a "$VAULT_LOG" 2>/dev/null || echo "[WARN] chattr +a not supported on this filesystem."
for q in cybershield-alerts.jsonl cybershield-siem.jsonl cybershield-triage.jsonl; do
    touch "$VAULT_DIR/$q"; chown root:"$GROUP" "$VAULT_DIR/$q"; chmod 0640 "$VAULT_DIR/$q"
done

MIN_CVSS="$MIN_CVSS" NET_DIR="$NET_DIR" VAULT_LOG="$VAULT_LOG" AUTO_OPEN_JSON="$AUTO_OPEN_JSON" \
REP_ORG="$REP_ORG" REP_LEGAL="$REP_LEGAL" REP_ROLE="$REP_ROLE" REP_REQ="$REP_REQ" REP_RET="$REP_RET" JURIS="$JURIS" TSA_URL="$TSA_URL" TSA_CA="$TSA_CA" XHASH="$XHASH" \
    python3 - "$ETC_DIR/config.json" <<'EOF_PY'
import json, os, sys
old = {}
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        old = json.load(f)
except (OSError, ValueError):
    pass
cfg = {"min_cvss": float(os.environ["MIN_CVSS"]),
       "net_log_dir": os.environ["NET_DIR"], "vault_log": os.environ["VAULT_LOG"], "tlp": "TLP:AMBER",
       "auto_open_min_cvss": json.loads(os.environ["AUTO_OPEN_JSON"])}
# Report fields: kept from the previous install unless given again (empty = the report's default text).
for key, env in (("report_org", "REP_ORG"), ("report_legal_basis", "REP_LEGAL"), ("report_examiner_role", "REP_ROLE"),
                 ("report_requester", "REP_REQ"), ("report_retention", "REP_RET")):
    value = os.environ.get(env, "") or (old.get(key, "") if isinstance(old, dict) else "")
    if value:
        cfg[key] = value
# Jurisdiction of the legal references (EU, or PT to add the Portuguese provisions): kept unless given again.
juris = (os.environ.get("JURIS", "") or (old.get("jurisdiction", "") if isinstance(old, dict) else "") or "EU").upper()
if juris not in ("EU", "PT"):
    print(f"[WARN] Unknown jurisdiction {juris!r}: using EU (EU and PT are supported).")
    juris = "EU"
cfg["jurisdiction"] = juris
# Report protection, kept unless given again: RFC 3161 timestamp authority, its CA certificate, extra digests.
prev = old if isinstance(old, dict) else {}
tsa = os.environ.get("TSA_URL", "").strip() or prev.get("tsa_url", "")
if tsa:
    if not tsa.startswith(("https://", "http://")):
        print(f"[WARN] --tsa must be an http(s) URL; ignored: {tsa!r}")
    else:
        cfg["tsa_url"] = tsa
ca = os.environ.get("TSA_CA", "").strip() or prev.get("tsa_ca_file", "")
if ca:
    cfg["tsa_ca_file"] = os.path.abspath(ca)
xh = os.environ.get("XHASH", "").strip()
extra = [h for h in (xh.lower().replace("-", "").split(",") if xh else prev.get("extra_hashes", [])) if h in ("md5", "sha1")]
if extra:
    cfg["extra_hashes"] = extra
# Evidence folder (sudo cybershield --set-evidence-dir): kept across reinstalls.
if prev.get("evidence_dir"):
    cfg["evidence_dir"] = prev["evidence_dir"]
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2, ensure_ascii=False)
EOF_PY
chown root:root "$ETC_DIR/config.json"; chmod 0644 "$ETC_DIR/config.json"

if [ -n "$ADD_USER" ] && id "$ADD_USER" >/dev/null 2>&1; then
    usermod -a -G "$GROUP" "$ADD_USER"
    echo "[OK] '$ADD_USER' added to '$GROUP' (log out and back in for it to take effect)."
fi

# Desktop notifications: started by each graphical session; users outside the group exit quietly.
if [[ "${NOTIFY,,}" == "n" ]]; then
    rm -f "$AUTOSTART"
else
    install -d -m 0755 /etc/xdg/autostart
    cat > "$AUTOSTART" <<'EOF_DESKTOP'
[Desktop Entry]
Type=Application
Name=CyberShield DFIR notifications
Comment=Desktop notifications for new CyberShield DFIR alerts
Exec=/usr/local/bin/cybershield --notify
Icon=/usr/share/icons/hicolor/scalable/apps/cybershield.svg
Terminal=false
X-GNOME-Autostart-enabled=true
EOF_DESKTOP
    chmod 0644 "$AUTOSTART"
    command -v notify-send >/dev/null || echo "[WARN] notify-send not found: sudo apt install libnotify-bin"
fi

# Application menu: the dashboard (v4.16). Group members see their detections; others get a clear message.
install -d -m 0755 /usr/share/applications
cat > /usr/share/applications/cybershield-dashboard.desktop <<'EOF_DASH'
[Desktop Entry]
Type=Application
Name=CyberShield DFIR
GenericName=Security dashboard
Comment=Sensor status, scans, most severe detections, activities and MITRE ATT&CK hypotheses (educational tool)
Exec=/usr/local/bin/cybershield --dashboard
Icon=/usr/share/icons/hicolor/scalable/apps/cybershield.svg
Terminal=false
Categories=System;Security;Monitor;
EOF_DASH
chmod 0644 /usr/share/applications/cybershield-dashboard.desktop
# CyberShield's own icon (v5.6.2): an original shield with a monitoring pulse.
if [ -f "$REPO_ROOT/linux/cybershield.svg" ]; then
    install -D -o root -g root -m 0644 "$REPO_ROOT/linux/cybershield.svg" /usr/share/icons/hicolor/scalable/apps/cybershield.svg
    gtk-update-icon-cache -q -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
if [[ "${DESK,,}" == "y" ]]; then
    DESK_UID="$(id -u "$SUDO_USER")"
    DESK_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    if runuser -u "$SUDO_USER" -- env HOME="$DESK_HOME" XDG_RUNTIME_DIR="/run/user/$DESK_UID" \
         DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$DESK_UID/bus" /usr/local/bin/cybershield --desktop-icon; then
        :
    else
        echo "[WARN] Could not put the icon on the desktop; later, as ${SUDO_USER}: cybershield --desktop-icon"
    fi
fi

# OpenSnitch (if installed): its connection events feed cs-lin-027/028. Only with consent; the original is kept.
if [ -f /etc/opensnitchd/default-config.json ]; then
    OSN_STATE="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import cybershield_linux as c; print(c.opensnitch_logging())' "$LIB_DIR" 2>/dev/null)" || OSN_STATE=""
    if [ "$OSN_STATE" = "off" ]; then
        OSN="y"; [ "$ASSUME_YES" -eq 1 ] || read -r -p "Let OpenSnitch log its connection events to syslog for CyberShield? [Y/n]: " OSN
        if [[ "${OSN,,}" != "n" ]]; then
            python3 "$LIB_DIR/cybershield_linux.py" --opensnitch-logging || echo "[WARN] Could not change the OpenSnitch configuration."
        fi
    fi
fi

# --- service: detection only, no GUI; sandboxed --------------------------------
RW_PATHS="$VAULT_DIR /var/log/cybershield"
CAPS="CAP_DAC_READ_SEARCH"
if [ -n "$NET_DIR" ]; then
    RW_PATHS="$RW_PATHS -$NET_DIR"
    CAPS="$CAPS CAP_DAC_OVERRIDE"   # network shares are often not owned by root
fi
# File integrity monitoring log (written by the daemon, readable by the 'cybershield' group).
install -d -o root -g "$GROUP" -m 0750 /var/log/cybershield
# Rotation of CyberShield's own logs (fim, health, behaviour, installer): weekly or at 20 MiB, 8 compressed copies.
# delaycompress keeps the newest copy readable, so the daemon finishes reading it after a rotation.
if [ -d /etc/logrotate.d ]; then
    cat > /etc/logrotate.d/cybershield <<EOF
/var/log/cybershield/*.log {
    weekly
    maxsize 20M
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    create 0640 root $GROUP
}
EOF
    chmod 0644 /etc/logrotate.d/cybershield
fi

# auditd rules for cs-lin-017/018/019/021 (loaded before the daemon starts, so loading them raises no alert).
AUDIT_RULES_SRC="$SCRIPT_DIR/audit/cybershield.rules"
HONEY_LIST="$ETC_DIR/honeytokens.list"     # "sha256  path" of each decoy this installer planted (root only)
CANARY_LIST="$ETC_DIR/canaries.list"       # "sha256  path" of each canary document (ransomware early warning, cs-lin-042)
CANARY_DIR_NAME="00-Archive"               # sorts first, so ransomware walking a folder in order reaches it early;
                                           # no space: auditd rule files cannot hold a path with one
# The running service would see this section (rule reload, decoy checks) as an attack: stop it until the restart below,
# and start it again whatever happens, so a failed install never leaves the machine unmonitored.
if systemctl is-active --quiet cybershield-dfir.service; then
    trap 'systemctl start cybershield-dfir.service 2>/dev/null || true' EXIT
    systemctl stop cybershield-dfir.service 2>/dev/null || true
fi

plant_decoy() { # plant_decoy PATH OWNER [aws|ssh]: a decoy credential, only where no file exists
    local path="$1" owner="$2" kind="${3:-aws}" dir id secret
    dir="$(dirname "$path")"
    # Never follow links and never write through something that is not a plain folder (a dangling ~/.aws link, say).
    if [ -L "$dir" ] || { [ -e "$dir" ] && [ ! -d "$dir" ]; } || [ -L "$path" ]; then
        echo "[INFO] $dir is a link or not a folder: no decoy planted there."
        return 0
    fi
    if [ -e "$path" ]; then
        grep -q "  $path\$" "$HONEY_LIST.new" 2>/dev/null || echo "[INFO] $path already exists (not a decoy of ours): left alone."
        return 0
    fi
    if [ ! -d "$dir" ]; then
        # mkdir, not install -d: coreutils' install hides why the folder could not be made (read-only, immutable).
        local why
        if ! why="$(mkdir -m 0700 "$dir" 2>&1)"; then
            echo "[INFO] Cannot create $dir: ${why##*: }$(lsattr -d "$(dirname "$dir")" 2>/dev/null | cut -c1-22 | grep -q i && echo " ($(dirname "$dir") is immutable, chattr +i)")."
            return 1
        fi
        chown "$owner:$(id -gn "$owner")" "$dir" || { rmdir "$dir"; return 1; }
    fi
    if [ "$kind" = ssh ]; then
        # A real but unused key (authorised nowhere), so it looks genuine to whoever steals it. No .pub file: desktop
        # keyrings load only keys that have one, so nothing legitimate reads this file at login.
        command -v ssh-keygen >/dev/null || return 1
        ( umask 077; ssh-keygen -q -t ed25519 -N '' -C "backup@nas" -f "$path" </dev/null >/dev/null ) || return 1
        rm -f "$path.pub"
    else
        id="AKIA$(head -c 600 /dev/urandom | LC_ALL=C tr -dc 'A-Z2-7' | cut -c1-16)"
        secret="$(head -c 900 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9/+' | cut -c1-40)"
        ( umask 077; printf '[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = eu-west-1\n' "$id" "$secret" > "$path" ) || return 1
    fi
    chown "$owner:$(id -gn "$owner")" "$path" || { rm -f "$path"; return 1; }
    chmod 0600 "$path"
    echo "$(sha256sum "$path" | cut -d' ' -f1)  $path" >> "$HONEY_LIST.new"
    echo "[OK] Decoy planted: $path"
}

CANARY_TEXT="CyberShield canary document: nobody uses it. If it changes, CyberShield raises an alert (cs-lin-042)."
CANARY_NAMES=("Accounts 2025.xlsx" "Contract signed.pdf" "Holiday photos.zip" "Tax return 2024.docx")

canary_leftover() { # true if DIR holds nothing, or only canary documents left by an earlier, unfinished install
    local dir="$1" f ok n
    for f in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
        [ -e "$f" ] || [ -L "$f" ] || continue
        if [ ! -f "$f" ] || [ -L "$f" ]; then return 1; fi
        ok=""
        for n in "${CANARY_NAMES[@]}"; do [ "${f##*/}" = "$n" ] && ok=1; done
        [ -n "$ok" ] || return 1
        [ "$(head -c 27 "$f")" = "${CANARY_TEXT:0:27}" ] || return 1
    done
    return 0
}

plant_canaries() { # plant_canaries DIR OWNER: a folder of ordinary-looking documents nobody uses, watched for changes
    local dir="$1" owner="$2" name f
    if [ -L "$dir" ] || { [ -e "$dir" ] && [ ! -d "$dir" ]; } || [ -L "$(dirname "$dir")" ] || [ ! -d "$(dirname "$dir")" ]; then
        echo "[INFO] $dir: not a plain folder (or its parent is missing): no canary planted there."
        return 0
    fi
    if [ -d "$dir" ]; then
        grep -q "  $dir/" "$CANARY_LIST.new" 2>/dev/null && return 0
        if ! canary_leftover "$dir"; then
            echo "[INFO] $dir already exists (not ours): left alone."
            return 0
        fi
        rm -f "$dir"/* && rmdir "$dir" || return 1      # what an unfinished install left (5.6.5): planted again
    fi
    mkdir -m 0700 "$dir" || return 1
    chown "$owner:$(id -gn "$owner")" "$dir" || { rmdir "$dir" 2>/dev/null; return 1; }
    for name in "${CANARY_NAMES[@]}"; do
        f="$dir/$name"
        # Plain text under a document's name: ransomware picks files by extension and does not check the content.
        # No pipe from 'yes': under pipefail its SIGPIPE would fail the line (the 5.6.5 bug).
        if ! ( umask 077; head -c 98304 < <(yes "$CANARY_TEXT" 2>/dev/null) > "$f" ) \
                || ! chown "$owner:$(id -gn "$owner")" "$f" || ! touch -d "2025-03-14 10:00" "$f"; then
            rm -f "$dir"/*; rmdir "$dir" 2>/dev/null
            sed -i "\|  $dir/|d" "$CANARY_LIST.new"
            return 1
        fi
        echo "$(sha256sum "$f" | cut -d' ' -f1)  $f" >> "$CANARY_LIST.new"
    done
    echo "[OK] Canary documents planted: $dir"
}

if command -v auditctl >/dev/null && [ -d /etc/audit/rules.d ] && [ -f "$AUDIT_RULES_SRC" ]; then
    RULES_TMP="$(mktemp)"
    cat "$AUDIT_RULES_SRC" > "$RULES_TMP"
    USER_HOME=""
    [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && USER_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    if [ -n "$USER_HOME" ] && [ -d "$USER_HOME/.ssh" ]; then
        echo "-w $USER_HOME/.ssh -p wa -k cs_persist" >> "$RULES_TMP"
    fi
    # Decoys: keep ours that are untouched, remove them if declined, plant new ones only where nothing exists.
    : > "$HONEY_LIST.new"; chmod 0600 "$HONEY_LIST.new"
    if [ -f "$HONEY_LIST" ]; then
        while read -r sum path; do
            [ -n "$path" ] && [ -f "$path" ] || continue
            if [ "$(sha256sum "$path" | cut -d' ' -f1)" != "$sum" ]; then
                echo "[INFO] $path changed since it was planted: no longer treated as a decoy, left alone."
            elif [[ "${HONEY,,}" == "n" ]]; then
                rm -f "$path"; rmdir --ignore-fail-on-non-empty "$(dirname "$path")" 2>/dev/null || true
                echo "[OK] Decoy removed: $path"
            else
                echo "$sum  $path" >> "$HONEY_LIST.new"
            fi
        done < "$HONEY_LIST"
    fi
    if [[ "${HONEY,,}" != "n" ]]; then
        # A decoy is a bonus: a problem planting one must never stop the installation.
        plant_decoy /root/.aws/credentials root || echo "[WARN] Could not plant /root/.aws/credentials (skipped)."
        if [ -n "$USER_HOME" ]; then
            plant_decoy "$USER_HOME/.aws/credentials" "$SUDO_USER" || echo "[WARN] Could not plant $USER_HOME/.aws/credentials (skipped)."
            plant_decoy "$USER_HOME/.ssh/id_ed25519_backup" "$SUDO_USER" ssh || echo "[WARN] Could not plant $USER_HOME/.ssh/id_ed25519_backup (skipped)."
        fi
        plant_decoy /root/.ssh/id_ed25519_backup root ssh || echo "[WARN] Could not plant /root/.ssh/id_ed25519_backup (skipped)."
    fi
    mv -f "$HONEY_LIST.new" "$HONEY_LIST"
    # Canaries (ransomware early warning): same care as the decoys; only with a desktop user to plant them for.
    : > "$CANARY_LIST.new"; chmod 0600 "$CANARY_LIST.new"
    if [ -f "$CANARY_LIST" ]; then
        while read -r sum path; do
            [ -n "$path" ] && [ -f "$path" ] || continue
            if [ "$(sha256sum "$path" | cut -d' ' -f1)" != "$sum" ]; then
                echo "[INFO] $path changed since it was planted: no longer treated as a canary, left alone."
            elif [[ "${CANARY,,}" == "n" ]]; then
                rm -f "$path"; rmdir --ignore-fail-on-non-empty "$(dirname "$path")" 2>/dev/null || true
            else
                echo "$sum  $path" >> "$CANARY_LIST.new"
            fi
        done < "$CANARY_LIST"
        [[ "${CANARY,,}" == "n" ]] && echo "[OK] Canary documents removed."
    fi
    if [ -n "$USER_HOME" ] && [[ "${CANARY,,}" != "n" ]] && [ -n "$CANARY" ]; then
        DOCS="$(runuser -u "$SUDO_USER" -- env HOME="$USER_HOME" xdg-user-dir DOCUMENTS 2>/dev/null || true)"
        for d in "$USER_HOME/$CANARY_DIR_NAME" "${DOCS:-$USER_HOME/Documents}/$CANARY_DIR_NAME"; do
            case "$d" in "$USER_HOME/$CANARY_DIR_NAME"|"$USER_HOME"/*/"$CANARY_DIR_NAME") ;; *) continue ;; esac
            [[ "$d" == *" "* ]] && { echo "[INFO] $d has a space in its path (auditd cannot watch it): skipped."; continue; }
            plant_canaries "$d" "$SUDO_USER" || echo "[WARN] Could not plant canary documents in $d (skipped)."
        done
    fi
    mv -f "$CANARY_LIST.new" "$CANARY_LIST"
    while read -r _ path; do dirname "$path"; done < "$CANARY_LIST" | sort -u | while read -r d; do
        echo "-w $d -p wa -k cs_canary" >> "$RULES_TMP"
    done
    [ -s "$CANARY_LIST" ] && echo "[OK] $(while read -r _ p; do dirname "$p"; done < "$CANARY_LIST" | sort -u | wc -l) canary folder(s) watched for changes (list: $CANARY_LIST)."
    while read -r _ path; do
        [ -n "$path" ] && echo "-w $path -p r -k cs_honeytoken" >> "$RULES_TMP"
    done < "$HONEY_LIST"
    [ -s "$HONEY_LIST" ] && echo "[OK] $(wc -l < "$HONEY_LIST") decoy credential file(s) watched (list: $HONEY_LIST)."
    AUDIT_WANT="$(grep -c -E '^-[aw] ' "$RULES_TMP")"
    AUDIT_LOADED="$(auditctl -l 2>/dev/null | grep -c -E '(-k |key=)cs_[a-z]+')" || AUDIT_LOADED=0
    AUDIT_OUT=""
    if [ -f /etc/audit/rules.d/cybershield.rules ] && cmp -s "$RULES_TMP" /etc/audit/rules.d/cybershield.rules \
            && [ "$AUDIT_LOADED" -ge "$AUDIT_WANT" ]; then
        # Same rules, already loaded: a reload would only remove and re-add them, which cs-lin-021 rightly reports.
        echo "[OK] auditd rules unchanged and loaded: not reloaded."
        rm -f "$RULES_TMP"
    else
        install -o root -g root -m 0640 "$RULES_TMP" /etc/audit/rules.d/cybershield.rules
        rm -f "$RULES_TMP"
        echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) auditd rules reloaded by the installer (expect cs-lin-021 for this reload)" >> /var/log/cybershield/installer.log 2>/dev/null || true
        AUDIT_OUT="$(augenrules --load 2>&1)" || true
    fi
    # augenrules can exit non-zero because of another package's rule: what matters is whether ours are loaded.
    AUDIT_LOADED="$(auditctl -l 2>/dev/null | grep -c -E '(-k |key=)cs_[a-z]+')" || AUDIT_LOADED=0
    if [ "$AUDIT_LOADED" -ge "$AUDIT_WANT" ]; then
        echo "[OK] auditd rules loaded ($AUDIT_LOADED: account files, log deletion, programs run, persistence, decoys, canaries)."
    else
        echo "[WARN] auditd rules installed but only $AUDIT_LOADED of $AUDIT_WANT are loaded. augenrules said:"
        printf '%s\n' "$AUDIT_OUT" | grep -v '^$' | tail -5 | sed 's/^/         /'
        echo "       Check: sudo auditctl -s (enabled 2 = rules locked until reboot); sudo systemctl status auditd"
    fi
else
    echo "[INFO] auditd is not installed: rules cs-lin-017/018/019/021/024/025/026 stay inactive (sudo apt install auditd, then reinstall)."
fi

cat > "$UNIT" <<EOF_SVC
[Unit]
Description=CyberShield DFIR v${CS_VERSION} detection daemon (educational)
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $LIB_DIR/cybershield_linux.py --daemon
Restart=on-failure
RestartSec=5
UMask=0027
ProtectSystem=strict
ProtectHome=read-only
# The real /tmp, /var/tmp and /dev/shm stay visible (read-only, ProtectSystem=strict): malware hides there,
# and the integrity monitor must see them (a private /tmp hid them in 4.14.0).
PrivateTmp=no
PrivateDevices=yes
BindReadOnlyPaths=-/dev/shm
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=$CAPS
ReadWritePaths=$RW_PATHS

[Install]
WantedBy=multi-user.target
EOF_SVC

# Daily check of every security layer (v5.2): runs the same checks as 'cybershield --doctor'; each failure becomes alert
# cs-lin-040. Persistent=true runs a missed check after the computer was off at the planned time.
cat > /etc/systemd/system/cybershield-doctor.service <<'EOF_DOC'
[Unit]
Description=CyberShield DFIR daily check of the security layers (educational)
After=cybershield-dfir.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/cybershield --doctor-daily
Nice=10
EOF_DOC
cat > /etc/systemd/system/cybershield-doctor.timer <<'EOF_DOT'
[Unit]
Description=CyberShield DFIR daily check of the security layers

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF_DOT
# Black box (v5.7.1): the detection service copies every log line it reads outside /var/log; making each day's file
# append-only takes CAP_LINUX_IMMUTABLE, kept out of the service's sandbox (least privilege). This root task sets it
# every 5 minutes, compresses older days and drops those past 30 days.
cat > /etc/systemd/system/cybershield-blackbox.service <<'EOF_BBS'
[Unit]
Description=CyberShield DFIR black box: append-only and rotation (educational)

[Service]
Type=oneshot
ExecStart=/usr/local/bin/cybershield --blackbox-seal
Nice=10
EOF_BBS
cat > /etc/systemd/system/cybershield-blackbox.timer <<'EOF_BBT'
[Unit]
Description=CyberShield DFIR black box: append-only every 5 minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=5min
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF_BBT
chmod 0644 /etc/systemd/system/cybershield-doctor.service /etc/systemd/system/cybershield-doctor.timer \
    /etc/systemd/system/cybershield-blackbox.service /etc/systemd/system/cybershield-blackbox.timer
systemctl daemon-reload
# Changes made by this installer (its own unit file, rules) are a package-style change, not an intrusion: the integrity
# monitor treats changes within 3 minutes of this line as context=package-manager, like dpkg/apt.
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) installed CyberShield DFIR by ${SUDO_USER:-root}" >> /var/log/cybershield/installer.log
chmod 0640 /var/log/cybershield/installer.log
systemctl enable cybershield-dfir.service >/dev/null
systemctl restart cybershield-dfir.service
sleep 1
if systemctl is-active --quiet cybershield-dfir.service; then
    # The daily check's timer catches up a missed run at once (Persistent=true): enabled only now that the service is up,
    # or it reported the service down during every install (seen on 2026-12-16 at 10:48, cs-lin-040).
    systemctl enable --now cybershield-doctor.timer >/dev/null 2>&1 && echo "[OK] Daily check of the security layers scheduled (cybershield-doctor.timer)."
    systemctl enable --now cybershield-blackbox.timer >/dev/null 2>&1 && systemctl start cybershield-blackbox.service >/dev/null 2>&1 \
        && echo "[OK] Black box: a copy of every log line read, append-only, outside /var/log (cybershield-blackbox.timer)."
    echo "[OK] Service running."
else
    echo "[ERROR] Service failed to start:"
    journalctl -u cybershield-dfir.service -n 20 --no-pager
    exit 1
fi

/usr/local/bin/cybershield --record-acceptance "${SUDO_USER:-root} (${ACCEPT_MODE})" || true
cybershield --verify || true
cat <<EOF_DONE

[OK] CyberShield DFIR v${CS_VERSION} installed.
  cybershield --dashboard       dashboard: status, scans, top detections, ATT&CK (also in the application menu)
  sudo cybershield --scan quick scan now (quick | full)
  sudo cybershield --verify     verify the audit vault
  cybershield --list            list recent alerts      (members of '$GROUP')
  cybershield --triage          open the triage console (as your normal user)
  cybershield --demo            open the console with a sample alert
  sudo cybershield --block IP   block a public IP with UFW
  cybershield --notify          desktop notifications (starts automatically at your next login)

Log out and back in (or reboot) so group membership and notifications take effect.
EOF_DONE
