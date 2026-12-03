@echo off
:: CyberShield DFIR v3.0 Modular Windows Installer (MIT License)
net session >nul 2>&1 || (powershell -Command "Start-Process '%~f0' -Verb RunAs" & exit /b)
powershell -NoProfile -ExecutionPolicy Bypass -Command "New-Item -ItemType Directory -Force -Path 'C:\ProgramData\CyberShield-Vault' | Out-Null; icacls 'C:\ProgramData\CyberShield-Vault' /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null; Copy-Item '%~dp0windows\cybershield_win.ps1" "%VAULT%\"
copy /Y "rules\sigma_rules.json' 'C:\ProgramData\CyberShield-Vault\cybershield_win.ps1' -Force; Write-Host '[OK] CyberShield DFIR v3.0 Modular installed.'"
pause
