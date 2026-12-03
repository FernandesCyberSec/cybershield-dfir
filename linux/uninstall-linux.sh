#!/bin/bash
# CyberShield DFIR v3.1 — Clean & Safe Uninstaller (Linux)
# License: MIT | Educational & Self-Learning Only
set -e

echo "=================================================================="
echo "  CyberShield DFIR v3.1 — Clean Uninstaller (Linux)"
echo "=================================================================="
read -p "Type YES to stop the service and remove CyberShield binaries: " ACK
[ "$ACK" != "YES" ] && exit 1

sudo systemctl disable --now cybershield-dfir.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/cybershield-dfir.service
sudo systemctl daemon-reload
sudo rm -rf /usr/local/lib/cybershield /etc/cybershield

read -p "Do you also want to unlock and delete the audit vault (/var/lib/cybershield-vault)? [y/N]: " DEL_VAULT
if [[ "${DEL_VAULT,,}" == "y" ]]; then
    sudo chattr -a /var/lib/cybershield-vault/cybershield-audit.log 2>/dev/null || true
    sudo rm -rf /var/lib/cybershield-vault
    echo "[OK] Audit vault removed."
else
    echo "[OK] Audit vault preserved at /var/lib/cybershield-vault."
fi

echo "[OK] CyberShield DFIR cleanly uninstalled."
