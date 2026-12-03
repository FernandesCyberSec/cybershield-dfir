#!/bin/bash
# CyberShield DFIR v3.0 — Modular Linux Installer
# License: MIT | Educational & Self-Learning Only (No Warranties)
set -e

if [ ! -t 0 ] && command -v x-terminal-emulator >/dev/null 2>&1; then
    exec x-terminal-emulator -e bash "$0" "$@"
fi

echo "=================================================================="
echo "  CyberShield DFIR v3.0 — Modular Installer (Linux)"
echo "  MIT License | Educational & Lab Use Only (No Warranties)"
echo "=================================================================="
read -p "Type YES to accept the MIT License & Educational Disclaimer: " ACK
[ "$ACK" != "YES" ] && exit 1

read -p "Select Language [EN/PT] (default EN): " LANG_SEL
LANG_SEL=${LANG_SEL^^}
[ "$LANG_SEL" != "PT" ] && LANG_SEL="EN"

read -p "Select Profile [LAB (CVSS>=0.0) / PROD (CVSS>=7.0)] (default LAB): " PROF_SEL
MIN_CVSS="0.0"
[ "${PROF_SEL^^}" = "PROD" ] && MIN_CVSS="7.0"

read -p "Optional Network Share Path for Dual-Write Logs (leave blank for Local Vault only): " NET_DIR

sudo mkdir -p /usr/local/lib/cybershield /etc/cybershield /var/lib/cybershield-vault
sudo cp -f "$(dirname "$0")/linux/cybershield_linux.py" /usr/local/lib/cybershield/cybershield_linux.py
sudo chown root:root /usr/local/lib/cybershield /usr/local/lib/cybershield/cybershield_linux.py /etc/cybershield /var/lib/cybershield-vault
sudo chmod 755 /usr/local/lib/cybershield /usr/local/lib/cybershield/cybershield_linux.py /etc/cybershield
sudo chmod 750 /var/lib/cybershield-vault

sudo touch /var/lib/cybershield-vault/cybershield-audit.log
sudo chmod 640 /var/lib/cybershield-vault/cybershield-audit.log
sudo chattr +a /var/lib/cybershield-vault/cybershield-audit.log 2>/dev/null || true

sudo tee /etc/cybershield/config.json >/dev/null << EOF_JSON
{
  "lang": "$LANG_SEL",
  "min_cvss": $MIN_CVSS,
  "net_log_dir": "$NET_DIR",
  "vault_log": "/var/lib/cybershield-vault/cybershield-audit.log"
}
EOF_JSON
sudo chmod 644 /etc/cybershield/config.json

sudo tee /etc/systemd/system/cybershield-dfir.service >/dev/null << 'EOF_SVC'
[Unit]
Description=CyberShield DFIR v3.0 Modular Defense & Forensics Daemon
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/lib/cybershield/cybershield_linux.py
Restart=always
RestartSec=5
ProtectSystem=strict
ReadWritePaths=/var/lib/cybershield-vault

[Install]
WantedBy=multi-user.target
EOF_SVC

sudo systemctl daemon-reload
sudo systemctl enable --now cybershield-dfir.service
echo "[OK] CyberShield DFIR v3.0 installed. Run 'sudo python3 /usr/local/lib/cybershield/cybershield_linux.py --verify' anytime."
