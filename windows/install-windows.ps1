<#
.SYNOPSIS
CyberShield DFIR v6.5 (Windows preview) — installer (MIT License, educational & lab use only).
.EXAMPLE
  .\install-windows.ps1                                   # interactive
  .\install-windows.ps1 -Yes -Mode PROD -NetDir \\nas\cybershield
#>
[CmdletBinding()]
# -Lang is still accepted so older unattended scripts keep working; it is ignored: CyberShield is in international English.
param([switch]$Yes, [string]$Lang = "", [string]$Mode = "", [string]$NetDir = "", [string]$ScriptBlockLogging = "")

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
Write-Host "  CyberShield DFIR v6.5.0 - Installer (Windows preview)"
Write-Host "  MIT License | Educational & lab use only (no warranties)"
Write-Host "=================================================================="
Write-Host "  Free, open-source software (MIT License), provided 'as is', without warranty of any kind, at your own"
Write-Host "  risk. The author accepts no responsibility or liability for any use or misuse, failure, damage, data loss"
Write-Host "  or decision based on it. Use it only on systems you own or are authorised to test. See DISCLAIMER.md."
if (-not $Yes) {
    if ((Read-Host "Type YES to accept the MIT License and the disclaimer (DISCLAIMER.md)") -ne "YES") { exit 1 }
    if (-not $Mode) { $Mode = (Read-Host "Profile [LAB = queue every alert / PROD = queue score >= 7.0] (default LAB)").ToUpper() }
    if (-not $PSBoundParameters.ContainsKey("NetDir")) { $NetDir = Read-Host "Optional network share (UNC) for the off-host log mirror (blank = none)" }
    if (-not $ScriptBlockLogging) {
        $ScriptBlockLogging = Read-Host "Turn on PowerShell script block logging (records the PowerShell code run on this computer, event 4104; needed by cs-win-4104)? [Y/n]"
    }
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

# Threat indicator feeds (v6.5): local only, never fetched. Administrators and SYSTEM only: a feed may be TLP:AMBER or RED.
$IntelDir = Join-Path $env:ProgramData "CyberShield\intel"
New-Item -ItemType Directory -Force -Path $IntelDir | Out-Null
& icacls.exe (Split-Path -Parent $IntelDir) /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls failed to restrict $(Split-Path -Parent $IntelDir)" }
$readme = Join-Path $IntelDir "README"
if (-not (Test-Path -LiteralPath $readme)) {
    [System.IO.File]::WriteAllText($readme, "Threat indicator feeds for CyberShield DFIR (nothing here is fetched or looked up online).`r`n" +
        "  *.txt   one indicator per line: IPv4/IPv6 address, domain, URL, MD5/SHA-1/SHA-256; '#' starts a comment`r`n" +
        "  *.json  a STIX 2.1 bundle; indicators whose pattern is made of equality comparisons joined by OR are used`r`n", $Utf8)
}

# PowerShell script block logging (event 4104): records the code PowerShell runs, after decoding, which is how an
# -EncodedCommand or a downloaded script becomes visible. It can record secrets typed into scripts; the log is readable
# by Administrators only.
if (-not $Yes -and $ScriptBlockLogging -match '^[Nn]') {
    Write-Host "[INFO] Script block logging left as it is: cs-win-4104 sees only what Windows already records."
} else {
    $sbl = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
    New-Item -Path $sbl -Force | Out-Null
    Set-ItemProperty -Path $sbl -Name EnableScriptBlockLogging -Value 1 -Type DWord
    Write-Host "[OK] PowerShell script block logging on (event 4104 in Microsoft-Windows-PowerShell/Operational)."
}
if (Get-WinEvent -ListLog "Microsoft-Windows-Sysmon/Operational" -ErrorAction SilentlyContinue) {
    Write-Host "[OK] Sysmon found: its process and network rules are active."
} else {
    Write-Host "[INFO] Sysmon is not installed: cs-win-sysmon-1 and cs-win-sysmon-3 stay inactive until it is (Microsoft Sysinternals, optional)."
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
Write-Host "[OK] CyberShield DFIR v6.5.0 (Windows preview) installed. From an elevated PowerShell:"
Write-Host "  & '$engine' -Verify          verify the audit vault"
Write-Host "  & '$engine' -List            list recent alerts"
Write-Host "  & '$engine' -Triage          open the triage console for the latest alert"
Write-Host "  & '$engine' -Block <IP>      block a public IP in Windows Defender Firewall"
Write-Host "  & '$engine' -Intel           local threat indicator feeds ($IntelDir)"
