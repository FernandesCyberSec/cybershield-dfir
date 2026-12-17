<#
.SYNOPSIS
CyberShield DFIR v6.5 (Windows preview) — uninstaller (keeps the audit vault unless -DeleteVault is given).
#>
[CmdletBinding()]
param([switch]$DeleteVault)

$ErrorActionPreference = "Stop"
$id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object System.Security.Principal.WindowsPrincipal $id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this uninstaller from an elevated PowerShell (Run as Administrator)."
}
if ((Read-Host "Type YES to remove CyberShield DFIR") -cne "YES") { exit 1 }

Unregister-ScheduledTask -TaskName "CyberShield DFIR Monitor" -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $env:ProgramFiles "CyberShield") -Recurse -Force -ErrorAction SilentlyContinue
$vault = Join-Path $env:ProgramData "CyberShield-Vault"
if ($DeleteVault) {
    if ((Read-Host "Delete the audit vault and its key at $vault? This cannot be undone. Type DELETE") -ceq "DELETE") {
        Remove-Item -LiteralPath $vault -Recurse -Force
        Write-Host "[OK] Audit vault removed."
    }
} else {
    Write-Host "[OK] Audit vault preserved at $vault."
}
Write-Host "[OK] Uninstalled. Firewall rules created by CyberShield were kept; list them with: Get-NetFirewallRule -Group 'CyberShield DFIR'"
Write-Host "[INFO] Kept, for you to decide: the indicator feeds in $(Join-Path $env:ProgramData 'CyberShield\intel') and PowerShell script block logging (HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging)."
