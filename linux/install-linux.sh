#!/usr/bin/env bash
# CyberShield DFIR v4.12 — Linux installer
# License: MIT | Educational & lab use only (no warranties)
#
# Interactive:      sudo bash linux/install-linux.sh
# Non-interactive:  sudo bash linux/install-linux.sh --yes --lang PT --profile PROD --net-dir /mnt/nas/cs --add-user alice \
#                                                    [--no-notify] [--auto-open 7.5|off]
#                   report fields (optional, kept across reinstalls): --org "Name" --legal-basis "..." --examiner-role "..."
#                                                    --requester "Name" --retention "..."
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ENGINE_SRC="$SCRIPT_DIR/cybershield_linux.py"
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

REP_ORG="" REP_LEGAL="" REP_ROLE="" REP_REQ="" REP_RET=""
ASSUME_YES=0 NOTIFY="" AUTO_OPEN="" LANG_SEL="" PROF_SEL="" NET_DIR="" NET_DIR_SET=0 ADD_USER="${SUDO_USER:-}" ADD_USER_SET=0
while [ $# -gt 0 ]; do
    case "$1" in
        --yes|-y)   ASSUME_YES=1 ;;
        --lang)     LANG_SEL="${2:-}"; shift ;;
        --profile)  PROF_SEL="${2:-}"; shift ;;
        --net-dir)  NET_DIR="${2:-}"; NET_DIR_SET=1; shift ;;
        --add-user) ADD_USER="${2:-}"; ADD_USER_SET=1; shift ;;
        --no-notify) NOTIFY="n" ;;
        --auto-open) AUTO_OPEN="${2:-}"; shift ;;
        --org)       REP_ORG="${2:-}"; shift ;;
        --legal-basis) REP_LEGAL="${2:-}"; shift ;;
        --examiner-role) REP_ROLE="${2:-}"; shift ;;
        --requester) REP_REQ="${2:-}"; shift ;;
        --retention) REP_RET="${2:-}"; shift ;;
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
echo "  CyberShield DFIR v4.12 — Installer (Linux)"
echo "  MIT License | Educational & lab use only (no warranties)"
echo "=================================================================="
cat <<'EOF_TERMS'
  EN: Open-source educational tool under the MIT License, provided "as is", without warranty of any
      kind. The author accepts no liability for its use, its reports or any damage, data loss or decision
      based on them. Test in a virtual machine first. Reports are not certified legal evidence.
  PT: Ferramenta educativa de código aberto sob a Licença MIT, fornecida "tal como está", sem garantias.
      O autor não assume responsabilidade pelo seu uso, pelos relatórios, nem por danos, perda de dados
      ou decisões neles baseadas. Teste primeiro numa máquina virtual. Os relatórios não são prova certificada.
  MITRE ATT&CK(R) is a registered trademark of The MITRE Corporation (see NOTICE).
EOF_TERMS
if [ "$ASSUME_YES" -ne 1 ]; then
    read -r -p "Type YES to accept the MIT License & educational disclaimer: " ACK
    [ "${ACK^^}" = "YES" ] || exit 1
    ACCEPT_MODE="typed YES"
else
    ACCEPT_MODE="--yes option"
    echo "[INFO] --yes: the terms above are accepted by running this installer."
fi

[ -n "$LANG_SEL" ] || ask LANG_SEL "Language [EN/PT] (default EN): " "EN"
LANG_SEL="${LANG_SEL^^}"; [ "$LANG_SEL" = "PT" ] || LANG_SEL="EN"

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

# --- files -------------------------------------------------------------------
getent group "$GROUP" >/dev/null || groupadd --system "$GROUP"
install -d -o root -g root -m 0755 "$LIB_DIR" "$ETC_DIR"
install -o root -g root -m 0755 "$ENGINE_SRC" "$LIB_DIR/cybershield_linux.py"
install -o root -g root -m 0644 "$RULES_SRC" "$ETC_DIR/sigma_rules.json"
install -o root -g root -m 0644 "$REPO_ROOT/integrations/attack/cybershield_layer.json" "$ETC_DIR/attack_layer.json"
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

LANG_SEL="$LANG_SEL" MIN_CVSS="$MIN_CVSS" NET_DIR="$NET_DIR" VAULT_LOG="$VAULT_LOG" AUTO_OPEN_JSON="$AUTO_OPEN_JSON" \
REP_ORG="$REP_ORG" REP_LEGAL="$REP_LEGAL" REP_ROLE="$REP_ROLE" REP_REQ="$REP_REQ" REP_RET="$REP_RET" \
    python3 - "$ETC_DIR/config.json" <<'EOF_PY'
import json, os, sys
old = {}
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        old = json.load(f)
except (OSError, ValueError):
    pass
cfg = {"lang": os.environ["LANG_SEL"], "min_cvss": float(os.environ["MIN_CVSS"]),
       "net_log_dir": os.environ["NET_DIR"], "vault_log": os.environ["VAULT_LOG"], "tlp": "TLP:AMBER",
       "auto_open_min_cvss": json.loads(os.environ["AUTO_OPEN_JSON"])}
# Report fields: kept from the previous install unless given again (empty = the report's default text).
for key, env in (("report_org", "REP_ORG"), ("report_legal_basis", "REP_LEGAL"), ("report_examiner_role", "REP_ROLE"),
                 ("report_requester", "REP_REQ"), ("report_retention", "REP_RET")):
    value = os.environ.get(env, "") or (old.get(key, "") if isinstance(old, dict) else "")
    if value:
        cfg[key] = value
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
Icon=security-high
Terminal=false
X-GNOME-Autostart-enabled=true
EOF_DESKTOP
    chmod 0644 "$AUTOSTART"
    command -v notify-send >/dev/null || echo "[WARN] notify-send not found: sudo apt install libnotify-bin"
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

# auditd rules for cs-lin-017/018/019/021 (loaded before the daemon starts, so loading them raises no alert).
AUDIT_RULES_SRC="$SCRIPT_DIR/audit/cybershield.rules"
if command -v auditctl >/dev/null && [ -d /etc/audit/rules.d ] && [ -f "$AUDIT_RULES_SRC" ]; then
    install -o root -g root -m 0640 "$AUDIT_RULES_SRC" /etc/audit/rules.d/cybershield.rules
    AUDIT_OUT="$(augenrules --load 2>&1)" || true
    # augenrules can exit non-zero because of another package's rule: what matters is whether ours are loaded.
    AUDIT_LOADED="$(auditctl -l 2>/dev/null | grep -c -E '(-k |key=)cs_(identity|logwipe)')" || AUDIT_LOADED=0
    if [ "$AUDIT_LOADED" -ge 6 ]; then
        echo "[OK] auditd rules loaded ($AUDIT_LOADED rules: account files, log deletion)."
    else
        echo "[WARN] auditd rules installed but only $AUDIT_LOADED of 6 are loaded. augenrules said:"
        printf '%s\n' "$AUDIT_OUT" | grep -v '^$' | tail -5 | sed 's/^/         /'
        echo "       Check: sudo auditctl -s (enabled 2 = rules locked until reboot); sudo systemctl status auditd"
    fi
else
    echo "[INFO] auditd is not installed: rules cs-lin-017/018/019/021 stay inactive (sudo apt install auditd, then reinstall)."
fi

cat > "$UNIT" <<EOF_SVC
[Unit]
Description=CyberShield DFIR v4.12 detection daemon (educational)
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 $LIB_DIR/cybershield_linux.py --daemon
Restart=on-failure
RestartSec=5
UMask=0027
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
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

systemctl daemon-reload
systemctl enable cybershield-dfir.service >/dev/null
systemctl restart cybershield-dfir.service
sleep 1
if systemctl is-active --quiet cybershield-dfir.service; then
    echo "[OK] Service running."
else
    echo "[ERROR] Service failed to start:"
    journalctl -u cybershield-dfir.service -n 20 --no-pager
    exit 1
fi

/usr/local/bin/cybershield --record-acceptance "${SUDO_USER:-root} (${ACCEPT_MODE})" || true
cybershield --verify || true
cat <<EOF_DONE

[OK] CyberShield DFIR v4.12 installed.
  sudo cybershield --verify     verify the audit vault
  cybershield --list            list recent alerts      (members of '$GROUP')
  cybershield --triage          open the triage console (as your normal user)
  cybershield --demo            open the console with a sample alert
  sudo cybershield --block IP   block a public IP with UFW
  cybershield --notify          desktop notifications (starts automatically at your next login)

Log out and back in (or reboot) so group membership and notifications take effect.
EOF_DONE
