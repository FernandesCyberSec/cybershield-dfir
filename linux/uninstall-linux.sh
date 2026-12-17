#!/usr/bin/env bash
# CyberShield DFIR v4.27 — Uninstaller (Linux)
# License: MIT | Educational & lab use only
# Keeps the audit vault (log + HMAC key) unless you explicitly choose to delete it.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    exec sudo bash "$0" "$@"
fi

VAULT_DIR=/var/lib/cybershield-vault

echo "=================================================================="
echo "  CyberShield DFIR v4.27 — Uninstaller (Linux)"
echo "=================================================================="
read -r -p "Type YES to stop the service and remove CyberShield: " ACK
[ "${ACK^^}" = "YES" ] || exit 1

systemctl disable --now cybershield-dfir.service 2>/dev/null || true
systemctl disable --now cybershield-doctor.timer 2>/dev/null || true
systemctl disable --now cybershield-blackbox.timer 2>/dev/null || true
rm -f /etc/systemd/system/cybershield-dfir.service /etc/systemd/system/cybershield-doctor.service /etc/systemd/system/cybershield-doctor.timer \
    /etc/systemd/system/cybershield-blackbox.service /etc/systemd/system/cybershield-blackbox.timer
systemctl daemon-reload
for list in /etc/cybershield/honeytokens.list /etc/cybershield/canaries.list; do   # decoys and canaries we planted
    [ -f "$list" ] || continue                                                     # are removed only if untouched
    while read -r sum path; do
        [ -n "$path" ] && [ -f "$path" ] || continue
        if [ "$(sha256sum "$path" | cut -d' ' -f1)" = "$sum" ]; then
            rm -f "$path"; rmdir --ignore-fail-on-non-empty "$(dirname "$path")" 2>/dev/null || true
            echo "[OK] Decoy removed: $path"
        else
            echo "[INFO] $path was changed after it was planted: left in place."
        fi
    done < "$list"
done
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    DESK_HOME="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
    DESK_DIR="$(runuser -u "$SUDO_USER" -- env HOME="$DESK_HOME" xdg-user-dir DESKTOP 2>/dev/null || true)"
    [ -n "$DESK_DIR" ] && [ "$DESK_DIR" != "$DESK_HOME" ] || DESK_DIR="$DESK_HOME/Desktop"
    if grep -qs '^Exec=/usr/local/bin/cybershield ' "$DESK_DIR/cybershield-dashboard.desktop"; then
        rm -f "$DESK_DIR/cybershield-dashboard.desktop" && echo "[OK] Desktop icon removed."
    fi
fi
rm -f /usr/share/icons/hicolor/scalable/apps/cybershield.svg
rm -rf /usr/local/lib/cybershield /etc/cybershield
rm -f /usr/local/bin/cybershield /etc/xdg/autostart/cybershield-notify.desktop /usr/share/applications/cybershield-dashboard.desktop /etc/logrotate.d/cybershield
pkill -f "cybershield_linux.py --notify" 2>/dev/null || true
if [ -f /etc/audit/rules.d/cybershield.rules ]; then
    rm -f /etc/audit/rules.d/cybershield.rules
    augenrules --load >/dev/null 2>&1 || true
fi

read -r -p "Also delete the audit vault and its HMAC key ($VAULT_DIR)? This cannot be undone. [y/N]: " DEL_VAULT
if [[ "${DEL_VAULT,,}" == "y" ]]; then
    chattr -a "$VAULT_DIR"/cybershield-audit*.log 2>/dev/null || true
    rm -rf "$VAULT_DIR" /var/log/cybershield
    getent group cybershield >/dev/null && groupdel cybershield || true
    echo "[OK] Audit vault and 'cybershield' group removed."
else
    echo "[OK] Audit vault and key preserved at $VAULT_DIR (verify later with the engine's --verify)."
fi

echo "[OK] CyberShield DFIR uninstalled. UFW rules added by CyberShield were left in place (list them with: sudo ufw status numbered)."
