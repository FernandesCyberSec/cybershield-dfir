@echo off
:: CyberShield DFIR v4.13 - Windows installer launcher (MIT License, educational use only)
:: Elevates if needed, then runs install-windows.ps1 from this folder.
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-windows.ps1" %*
pause
