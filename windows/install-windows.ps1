<#
.SYNOPSIS
CyberShield DFIR v4.17 — Windows installer (MIT License, educational & lab use only).
.EXAMPLE
  .\install-windows.ps1                                   # interactive
  .\install-windows.ps1 -Yes -Mode PROD -NetDir \\nas\cybershield
#>
[CmdletBinding()]
# -Lang is still accepted so older unattended scripts keep working; it is ignored: CyberShield is in international English.
param([switch]$Yes, [string]$Lang = "", [string]$Mode = "", [string]$NetDir = "")

$ErrorActionPreference = "Stop"
$id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object System.Security.Principal.WindowsPrincipal $id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this installer from an elevated PowerShell (Run as Administrator)."
}

$Repo       = Split-Path -Parent $PSScriptRoot
$EngineSrc  = Join-Path $PSScriptRoot "cybershield_win.ps1"
$RulesSrc   = Join-Path $Repo "rules\sigma_rules.json"
$InstallDir = Join-Path $env:ProgramFiles "CyberShield"
$VaultDir   = Join-Path $env:ProgramData "CyberShield-Vault"
$TaskName   = "CyberShield DFIR Monitor"
$Utf8       = New-Object System.Text.UTF8Encoding $false
foreach ($f in $EngineSrc, $RulesSrc) { if (-not (Test-Path -LiteralPath $f)) { throw "Missing $f - run from a full copy of the repository." } }
$null = Get-Content -LiteralPath $RulesSrc -Raw | ConvertFrom-Json   # fails early on invalid JSON

Write-Host "=================================================================="
Write-Host "  CyberShield DFIR v4.17 - Installer (Windows)"
Write-Host "  MIT License | Educational & lab use only (no warranties)"
Write-Host "=================================================================="
Write-Host "  Free, open-source, non-commercial software, provided 'as is' without warranty of any kind. To the"
Write-Host "  maximum extent permitted by law the author accepts no liability for any damage, data loss, undetected"
Write-Host "  incident, cost, fine or decision arising from its use. Use it only on systems you own or are authorised"
Write-Host "  in writing to monitor; you are responsible for complying with the law. Reports are not certified evidence."
Write-Host "  Full terms: DISCLAIMER.md in the repository."
if (-not $Yes) {
    if ((Read-Host "Type YES to accept these terms (DISCLAIMER.md) and the MIT License") -ne "YES") { exit 1 }
    if (-not $Mode) { $Mode = (Read-Host "Profile [LAB = queue every alert / PROD = queue score >= 7.0] (default LAB)").ToUpper() }
    if (-not $PSBoundParameters.ContainsKey("NetDir")) { $NetDir = Read-Host "Optional network share (UNC) for the off-host log mirror (blank = none)" }
}
if ($Lang) { Write-Host "[INFO] -Lang is ignored: all text and reports are in international English." }
$Mode = $Mode.ToUpper()
$minCvss = if ($Mode -eq "PROD") { 7.0 } else { 0.0 }

# Program files: read-only for users.
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -LiteralPath $EngineSrc -Destination (Join-Path $InstallDir "cybershield_win.ps1") -Force

# Vault: SYSTEM and Administrators only, no inherited permissions.
New-Item -ItemType Directory -Force -Path $VaultDir | Out-Null
& icacls.exe $VaultDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed to restrict $VaultDir" }
Copy-Item -LiteralPath $RulesSrc -Destination (Join-Path $VaultDir "sigma_rules.json") -Force
Copy-Item -LiteralPath (Join-Path $Repo "integrations\attack\cybershield_layer.json") -Destination (Join-Path $VaultDir "attack_layer.json") -Force

$log = Join-Path $VaultDir "cybershield-audit.log"
$key = Join-Path $VaultDir ".vault.key"
if ((Test-Path -LiteralPath $log) -and (Get-Item -LiteralPath $log).Length -gt 0 -and -not (Test-Path -LiteralPath $key)) {
    $legacy = Join-Path $VaultDir ("cybershield-audit.legacy-{0}.log" -f (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ"))
    Write-Host "[INFO] Archiving the pre-4.1 (unkeyed) vault to $legacy"
    Move-Item -LiteralPath $log -Destination $legacy
    Remove-Item -LiteralPath "$log.head" -ErrorAction SilentlyContinue
}
if (-not (Test-Path -LiteralPath $key)) {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($bytes); $rng.Dispose()
    [System.IO.File]::WriteAllText($key, (-join ($bytes | ForEach-Object { $_.ToString("x2") })), $Utf8)
}

$cfg = [ordered]@{ min_cvss = $minCvss; net_log_dir = $NetDir; tlp = "TLP:AMBER" }
[System.IO.File]::WriteAllText((Join-Path $VaultDir "config.json"), ($cfg | ConvertTo-Json), $Utf8)

# Detection runs as SYSTEM in session 0 (no GUI). The console is opened by the analyst with -Triage.
$engine = Join-Path $InstallDir "cybershield_win.ps1"
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$engine`" -Monitor"
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $engine -Verify
Write-Host ""
Write-Host "[OK] CyberShield DFIR v4.15 installed. From an elevated PowerShell:"
Write-Host "  & '$engine' -Verify          verify the audit vault"
Write-Host "  & '$engine' -List            list recent alerts"
Write-Host "  & '$engine' -Triage          open the triage console for the latest alert"
Write-Host "  & '$engine' -Block <IP>      block a public IP in Windows Defender Firewall"
