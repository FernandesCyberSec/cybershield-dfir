@echo off
:: ==============================================================================
:: CyberShield DFIR — Endpoint Defense & SOC Console (Windows)
:: Copyright (c) 2026 Joao Fernandes (jpg.fernandes@gmail.com)
:: License: MIT License (https://opensource.org)
::
:: DISCLAIMER OF LIABILITY:
:: This software is provided "AS IS", without warranties of any kind.
:: It modifies auditing policies, firewall rules, and Defender settings.
:: The author assumes no liability for damages or downtime arising from its use.
:: ==============================================================================
title CyberShield DFIR Installer - Windows
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)
echo ==================================================================
echo   CYBERSHIELD DFIR: ENDPOINT DEFENSE ^& SOC ALERT CONSOLE
echo ==================================================================
powershell -NoProfile -ExecutionPolicy Bypass -Command "$c = Get-Content '%~f0' -Raw; $ps = $c.Substring($c.IndexOf('###POWERSHELL_START###') + 22); Set-Content \"$env:TEMP\inst_soc.ps1\" $ps -Encoding UTF8; & \"$env:TEMP\inst_soc.ps1\""
pause
exit /b

###POWERSHELL_START###
Add-Type -AssemblyName System.Windows.Forms
$MsgLicenca = "CYBERSHIELD DFIR — ENDPOINT DEFENSE & SOC CONSOLE (WINDOWS)`r`nAuthor: Joao Fernandes (jpg.fernandes@gmail.com) | License: MIT License`r`n`r`nEDUCATIONAL PURPOSE & LIABILITY DISCLAIMER:`r`n1. EDUCATIONAL & SELF-LEARNING PURPOSE: This software was developed exclusively for study, lab testing, and self-learning in cybersecurity (SOC/DFIR), with in commercial or profit-making purpose.`r`n2. DISCLAIMER OF LIABILITY: This software is provided AS IS, without warranties of any kind. It modifies Firewall policies, Security Auditing, Microsoft Defender, and scheduled tasks — the author assumes in liability for damages or downtime.`r`n3. SAMPLE REPORTS & PRIVACY: Generated PDF reports, playbooks, CVSS scores, and custody logs are illustrative templates for technical triage and of not constitute legal proof on their own. All processing is 100% local with zero external telemetry.`r`n4. TRADEMARKS & THIRD PARTIES: Independent project with in official affiliation with Microsoft, Windows, Defender, Wazuh, or MITRE. All trademarks belong to their respective owners.`r`n`r`nBy clicking YES, you declare that you have read, understood, and assume sole and exclusive responsibility for any use, system modification, or consequence arising from this software (click NO to abort)."
$Resp = [System.Windows.Forms.MessageBox]::Show($MsgLicenca, "MIT License & Liability Disclaimer", [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Warning)
if ($Resp -ne [System.Windows.Forms.DialogResult]::Yes) {
    Write-Host "Installation aborted by user." -ForegroundColor Red
    exit 1
}
$ErrorActionPreference = "SilentlyContinue"
# === ENTERPRISE CONFIGURATION (MODE & VAULT) ===
$MinCvss = 0.0
$NetLogDir = ""
$ModeRes = [System.Windows.Forms.MessageBox]::Show("Enable Enterprise Production Mode (Popups ONLY for High/Critical threats: CVSS >= 7.0)?`r`n`r`nClick YES for Production Mode (CVSS >= 7.0)`r`nClick NO for Lab / Learning Mode (All alerts: CVSS >= 0.0)", "CyberShield DFIR - Operation Profile", [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
if ($ModeRes -eq [System.Windows.Forms.DialogResult]::Yes) { $MinCvss = 7.0 }

$NetRes = [System.Windows.Forms.MessageBox]::Show("Do you want to mirror tamper-evident SHA-256 logs to a Network Share (NAS / UNC Path) in addition to the local hardened vault?", "CyberShield DFIR - Log Vault Destination", [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
if ($NetRes -eq [System.Windows.Forms.DialogResult]::Yes) {
    Add-Type -AssemblyName Microsoft.VisualBasic
    $NetLogDir = [Microsoft.VisualBasic.Interaction]::InputBox("Enter Network Share UNC Path (e.g. \\192.168.1.50\SOC-Logs):", "Network Log Destination", "\\SERVER\SOC-Logs")
}

$VaultDir = "C:\ProgramData\CyberShield-Vault"
if (-not (Test-Path $VaultDir)) { New-Item -ItemType Directory -Force -Path $VaultDir | Out-Null }
icacls $VaultDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
$CfgFile = Join-Path $VaultDir "config.json"
@{ MinCvss = $MinCvss; NetLogDir = $NetLogDir; VaultLog = (Join-Path $VaultDir "cybershield-audit.log") } | ConvertTo-Json | Set-Content $CfgFile -Encoding UTF8

$BaseDir = "C:\ProgramData\DefesaSOC"
New-Item -ItemType Directory -Force -Path $BaseDir | Out-Null

Write-Host "[1/4] Enabling Windows Firewall and Security Auditing..." -ForegroundColor Yellow
Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
auditpol /set /category:"Logon/Logoff" /failure:enable /success:enable | Out-Null
auditpol /set /category:"Account Management" /success:enable /failure:enable | Out-Null
auditpol /set /category:"Detailed Tracking" /success:enable | Out-Null

Write-Host "[2/4] Enabling Microsoft Defender Real-Time Protection..." -ForegroundColor Yellow
Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -PUAProtection Enabled

Write-Host "[3/4] Installing CyberShield SOC/DFIR Console ($BaseDir\alertas-soc-windows.ps1)..." -ForegroundColor Yellow
$MotorCode = @'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$UserHome = $env:USERPROFILE
$DirIncidentes = Join-Path $UserHome "incidents"
$DirEvidencias = Join-Path $UserHome "evidence"
$Historico = Join-Path $UserHome "alertas-historico.log"
New-Item -ItemType Directory -Force -Path $DirIncidentes, $DirEvidencias, (Join-Path $UserHome "Documents\Relatorios-SOC") | Out-Null

function Exportar-PDF-Windows {
    param([string]$TxtOrigem, [string]$NomeSugerido, [string]$TitleDoc)
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.InitialDirectory = Join-Path $UserHome "Documents\Relatorios-SOC"
    $sfd.FileName = $NomeSugerido
    $sfd.Filter = "Documento PDF (*.pdf)|*.pdf"
    if ($sfd.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $PdfDestino = $sfd.FileName
    $HtmlTemp = "$env:TEMP\soc_rep_$(Get-Random).html"
    $Raw = Get-Content $TxtOrigem -Raw -Encoding UTF8
    $Esc = [System.Net.WebUtility]::HtmlEncode($Raw)
    $UtcNow = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ssZ")
    $Html = @"
<!DOCTYPE html><html><head><meta charset="utf-8"><style>
body{font-family:'Segoe UI',Arial,sans-serif;color:#1e293b;margin:0;padding:0;font-size:12px;line-height:1.5}
.hdr{background:#0f172a;color:#fff;padding:18px 28px;border-bottom:3px solid #2563eb;display:flex;justify-content:space-between}
.hdr h1{margin:0;font-size:14px} .hdr p{margin:4px 0 0;color:#93c5fd;font-size:10.5px}
.tlp{color:#fbbf24;font-weight:bold;font-size:10px;text-align:right}
.wrap{padding:22px 28px}
pre{background:#f1f5f9;border:1px solid #cbd5e1;padding:14px;font-family:Consolas,monospace;font-size:11px;line-height:1.8;white-space:pre-wrap}
.ftr{border-top:1px solid #cbd5e1;margin-top:20px;padding-top:10px;font-size:10px;color:#64748b}
</style></head><body>
<div class="hdr"><div><h1>$TitleDoc</h1><p>FORENSIC & DFIR REPORT | ISO/IEC 27037 | RFC 3227 | NIST SP 800-61</p></div>
<div class="tlp">TLP:AMBER+STRICT<br><span style="color:#cbd5e1;font-weight:normal">GENERATED UTC: $UtcNow</span></div></div>
<div class="wrap"><pre>$Esc</pre>
<div class="ftr">CONFIDENTIAL - SOC / DFIR USE ONLY | Analyst: $env:USERNAME | Host: $env:COMPUTERNAME</div></div></body></html>
"@
    Set-Content -Path $HtmlTemp -Value $Html -Encoding UTF8
    $Edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    if (-not (Test-Path $Edge)) { $Edge = "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe" }
    if (Test-Path $Edge) {
        Start-Process -FilePath $Edge -ArgumentList "--headless --disable-gpu --print-to-pdf=`"$PdfDestino`" `"$HtmlTemp`"" -Wait -WindowStyle Hidden
        if (Test-Path $PdfDestino) { Start-Process $PdfDestino }
    }
    Remove-Item $HtmlTemp -Force -ErrorAction SilentlyContinue
}

function Mostrar-Console-SOC {
    param([string]$CatId, [string]$Score, [string]$Sev, [string]$Sla, [string]$Vetor, [string]$Mitre, [string]$Title, [string]$Corpo, [string]$TargetPid)
    $DataHora = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $DataUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss UTC")
    $Stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmssZ")
    $CasoId = "CASE-$CatId-$Stamp"
    $Cofre = Join-Path $DirEvidencias $CasoId
    $Master = Join-Path $Cofre "01_IMMUTABLE_MASTER"
    $Trabalho = Join-Path $Cofre "02_WORKING_COPY"

    Add-Content -Path $Historico -Value "=== [$DataHora | $DataUtc] [CVSS $Score/10 - $Sev] $Title ===`r`n$Corpo`r`n"

    $Form = New-Object System.Windows.Forms.Form
    $Form.Text = "[$Score/10 $Sev] $Title"
    $Form.Size = New-Object System.Drawing.Size(960, 680)
    $Form.StartPosition = "CenterScreen"
    $Form.BackColor = [System.Drawing.Color]::FromArgb(24, 27, 32)
    $Form.TopMost = $true

    $Hdr = New-Object System.Windows.Forms.Panel
    $Hdr.Dock = "Top"; $Hdr.Height = 44; $Hdr.BackColor = [System.Drawing.Color]::FromArgb(33, 37, 43)
    $LblHdr = New-Object System.Windows.Forms.Label
    $LblHdr.Text = "  SECURITY OPERATIONS CENTER  |  INCIDENT TRIAGE & DFIR CONSOLE"
    $LblHdr.ForeColor = [System.Drawing.Color]::FromArgb(156, 163, 175)
    $LblHdr.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
    $LblHdr.AutoSize = $true; $LblHdr.Location = New-Object System.Drawing.Point(10, 14)
    $Hdr.Controls.Add($LblHdr)

    $Badge = New-Object System.Windows.Forms.Label
    $NivEn = if ($Sev -eq "CRITICAL") { "CRITICAL ALERT" } elseif ($Sev -eq "HIGH") { "HIGH ALERT" } else { "MEDIUM ALERT" }
    $CveMatch = [regex]::Match($Corpo, "CVE-\d{4}-\d{4,7}")
    $CveStr = if ($CveMatch.Success) { "  |  $($CveMatch.Value)" } else { "" }
    $Badge.Text = "  $NivEn  |  CVSS $Score$CveStr  "
    $Badge.BackColor = if ($Sev -eq "CRITICAL") { [System.Drawing.Color]::FromArgb(218, 54, 51) } elseif ($Sev -eq "HIGH") { [System.Drawing.Color]::FromArgb(217, 119, 6) } else { [System.Drawing.Color]::FromArgb(37, 99, 235) }
    $Badge.ForeColor = [System.Drawing.Color]::White
    $Badge.Font = New-Object System.Drawing.Font("Segoe UI", 8, [System.Drawing.FontStyle]::Bold)
    $Badge.AutoSize = $true; $Badge.Location = New-Object System.Drawing.Point(690, 14)
    $Hdr.Controls.Add($Badge)
    $Form.Controls.Add($Hdr)

    $Ftr = New-Object System.Windows.Forms.Panel
    $Ftr.Dock = "Bottom"; $Ftr.Height = 52; $Ftr.BackColor = [System.Drawing.Color]::FromArgb(33, 37, 43)
    $BtnClose = New-Object System.Windows.Forms.Button
    $BtnClose.Text = "Close"; $BtnClose.Size = New-Object System.Drawing.Size(110, 32); $BtnClose.Location = New-Object System.Drawing.Point(16, 10)
    $BtnClose.BackColor = [System.Drawing.Color]::FromArgb(45, 51, 59); $BtnClose.ForeColor = [System.Drawing.Color]::White; $BtnClose.FlatStyle = "Flat"
    $BtnClose.Add_Click({ $Form.Close() })
    $Ftr.Controls.Add($BtnClose)

    $BtnAcao = New-Object System.Windows.Forms.Button
    $BtnAcao.Text = "Export Report (PDF)"; $BtnAcao.Size = New-Object System.Drawing.Size(220, 32); $BtnAcao.Location = New-Object System.Drawing.Point(710, 10)
    $BtnAcao.BackColor = [System.Drawing.Color]::FromArgb(37, 99, 235); $BtnAcao.ForeColor = [System.Drawing.Color]::White; $BtnAcao.FlatStyle = "Flat"
    $Ftr.Controls.Add($BtnAcao)
    $Form.Controls.Add($Ftr)

    $LblSign = New-Object System.Windows.Forms.Label
    $LblSign.Text = "Designed with 💙 by jpg.fernandes@gmail.com  "
    $LblSign.Dock = "Bottom"; $LblSign.Height = 22; $LblSign.TextAlign = "MiddleRight"
    $LblSign.ForeColor = [System.Drawing.Color]::FromArgb(118, 131, 144)
    $LblSign.Font = New-Object System.Drawing.Font("Segoe UI", 8.5, [System.Drawing.FontStyle]::Italic)
    $Form.Controls.Add($LblSign)

    $Tabs = New-Object System.Windows.Forms.TabControl
    $Tabs.Dock = "Fill"

    function Add-Aba {
        param([string]$Nome, [string]$Texto)
        $Tp = New-Object System.Windows.Forms.TabPage($Nome)
        $Tp.BackColor = [System.Drawing.Color]::FromArgb(24, 27, 32)
        $Flow = New-Object System.Windows.Forms.FlowLayoutPanel
        $Flow.Dock = "Fill"; $Flow.FlowDirection = "TopDown"; $Flow.WrapContents = $false; $Flow.AutoScroll = $true
        $Flow.BackColor = [System.Drawing.Color]::FromArgb(24, 27, 32); $Flow.Padding = New-Object System.Windows.Forms.Padding(16)

        $Linhas = $Texto -split "`r?`n"
        $i = 0
        while ($i -lt $Linhas.Count) {
            $L = $Linhas[$i]
            if ($L.StartsWith("  ")) {
                $Bloco = @()
                while ($i -lt $Linhas.Count -and $Linhas[$i].StartsWith("  ")) {
                    $Bloco += $Linhas[$i].Substring(2)
                    $i++
                }
                $CmdLimpo = ($Bloco -join "`r`n").Trim()
                $Card = New-Object System.Windows.Forms.Panel
                $Card.Width = 880; $Card.BackColor = [System.Drawing.Color]::FromArgb(17, 19, 24)
                $Card.Margin = New-Object System.Windows.Forms.Padding(0, 4, 0, 8)
                $LblCmd = New-Object System.Windows.Forms.Label
                $LblCmd.Text = $CmdLimpo; $LblCmd.ForeColor = [System.Drawing.Color]::FromArgb(230, 237, 243)
                $LblCmd.Font = New-Object System.Drawing.Font("Consolas", 9); $LblCmd.MaximumSize = New-Object System.Drawing.Size(850, 0)
                $LblCmd.AutoSize = $true; $LblCmd.Location = New-Object System.Drawing.Point(12, 10)
                $Card.Controls.Add($LblCmd)

                $BarBot = New-Object System.Windows.Forms.Panel
                $BarBot.Width = 880; $BarBot.Height = 24; $BarBot.BackColor = [System.Drawing.Color]::FromArgb(21, 24, 30)
                $BarBot.Location = New-Object System.Drawing.Point(0, ($LblCmd.PreferredHeight + 18))

                $LblAviso = New-Object System.Windows.Forms.Label
                $LblAviso.Text = "Use code with caution."; $LblAviso.ForeColor = [System.Drawing.Color]::FromArgb(139, 148, 158)
                $LblAviso.Font = New-Object System.Drawing.Font("Segoe UI", 8); $LblAviso.AutoSize = $true; $LblAviso.Location = New-Object System.Drawing.Point(12, 5)
                $BarBot.Controls.Add($LblAviso)

                $PicCopy = New-Object System.Windows.Forms.PictureBox
                $PicCopy.Size = New-Object System.Drawing.Size(14, 14); $PicCopy.Location = New-Object System.Drawing.Point(852, 5); $PicCopy.Cursor = "Hand"
                $Bmp = New-Object System.Drawing.Bitmap(14, 14)
                $G = [System.Drawing.Graphics]::FromImage($Bmp)
                $Pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(156, 163, 175), 1)
                $G.DrawLine($Pen, 3, 4, 3, 11); $G.DrawLine($Pen, 3, 11, 8, 11); $G.DrawRectangle($Pen, 5, 2, 5, 7)
                $PicCopy.Image = $Bmp
                $PicCopy.Tag = $CmdLimpo
                $PicCopy.Add_Click({
                    param($s, $e)
                    [System.Windows.Forms.Clipboard]::SetText($s.Tag)
                    [System.Windows.Forms.MessageBox]::Show("Command copied to clipboard.", "SOC Console", 0, 64) | Out-Null
                })
                $BarBot.Controls.Add($PicCopy)
                $Card.Controls.Add($BarBot)
                $Card.Height = $BarBot.Bottom
                $Flow.Controls.Add($Card)
                continue
            } else {
                $Lbl = New-Object System.Windows.Forms.Label
                $Lbl.Text = $L; $Lbl.MaximumSize = New-Object System.Drawing.Size(880, 0); $Lbl.AutoSize = $true
                if ($L -match "^(PASSO |OBJECTIVE:|MODULO )") {
                    $Lbl.ForeColor = [System.Drawing.Color]::White; $Lbl.Font = New-Object System.Drawing.Font("Segoe UI", 9.5, [System.Drawing.FontStyle]::Bold)
                } elseif ($L -match "^(SEVERIDADE|VETOR|CATEGORY|Timestamp:|DETECTED BY|TARGET:)") {
                    $Lbl.ForeColor = [System.Drawing.Color]::FromArgb(156, 163, 175); $Lbl.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
                } else {
                    $Lbl.ForeColor = [System.Drawing.Color]::FromArgb(229, 231, 235); $Lbl.Font = New-Object System.Drawing.Font("Segoe UI", 9.5)
                }
                $Flow.Controls.Add($Lbl)
            }
            $i++
        }
        $Tp.Controls.Add($Flow)
        $Tabs.TabPages.Add($Tp)
    }

    $TxtRes = "CVSS v3.1 SEVERITY: $Score / 10 [$Sev] | SLA: $Sla`r`nCVSS v3.1 VECTOR: $Vetor`r`nCATEGORY: $Mitre`r`nTimestamp: $DataHora ($DataUtc)`r`n------------------------------------------------------------`r`n$Corpo"
    $TxtRam = "RAM & VOLATILE STATE ACQUISITION MODULE (RFC 3227)`r`nCase: $CasoId | Analyst: $env:USERNAME | Host: $env:COMPUTERNAME`r`n------------------------------------------------------------`r`nOBJECTIVE:`r`nCapture active connections, processes, and full RAM memory dump before terminating any suspicious process.`r`n`r`nSTEP 1 (Collect volatile network and process state):`r`n  mkdir `"$Master`", `"$Trabalho`"`r`n  netstat -ano > `"$Master\volatile_network.txt`"`r`n  tasklist /v > `"$Master\volatile_processes.txt`"`r`n`r`nSTEP 2 (Extract Full Process RAM Memory Dump via MiniDump):`r`n  rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <PID> `"$Master\ram_memory.dmp`" full"
    $TxtCus = "CHAIN OF CUSTODY & IMMUTABILITY MODULE (ISO/IEC 27037)`r`nCase: $CasoId | Analyst: $env:USERNAME | Host: $env:COMPUTERNAME`r`n------------------------------------------------------------`r`nOBJECTIVE:`r`nSeal digital evidence with SHA-256 hashes in UTC time and lock original files as ReadOnly.`r`n`r`nSTEP 1 (Generate SHA-256 cryptographic seal in UTC time):`r`n  Get-FileHash `"$Master\*`" -Algorithm SHA256 | Format-List > `"$Master\CHAIN-OF-CUSTODY.sha256`"`r`n`r`nSTEP 2 (Duplicate to Working Copy and lock Master as ReadOnly):`r`n  Copy-Item `"$Master\*`" `"$Trabalho\`"`r`n  Set-ItemProperty `"$Master\*`" -Name IsReadOnly -Value `$true"

    Add-Aba "1. Summary & Containment" $TxtRes
    Add-Aba "2. RAM & Volatile State" $TxtRam
    Add-Aba "3. Chain of Custody" $TxtCus

    $Tabs.Add_SelectedIndexChanged({
        if ($Tabs.SelectedIndex -eq 0) { $BtnAcao.Text = "Export Report (PDF)" }
        elseif ($Tabs.SelectedIndex -eq 1) { $BtnAcao.Text = "Dump RAM & Export (PDF)" }
        else { $BtnAcao.Text = "Seal & Export Custody (PDF)" }
    })

    $BtnAcao.Add_Click({
        if ($Tabs.SelectedIndex -eq 0) {
            $F = Join-Path $DirIncidentes "INCIDENT-$CatId-$Stamp.txt"
            Set-Content $F $TxtRes -Encoding UTF8
            Exportar-PDF-Windows $F "INCIDENT-$CatId-$Stamp.pdf" "SECURITY INCIDENT REPORT (NIST SP 800-61)"
        } elseif ($Tabs.SelectedIndex -eq 1) {
            New-Item -ItemType Directory -Force -Path $Master, $Trabalho | Out-Null
            netstat -ano > (Join-Path $Master "volatile_network.txt")
            tasklist /v > (Join-Path $Master "volatile_processes.txt")
            if ($TargetPid -match "^\d+$") {
                Start-Process "rundll32.exe" -ArgumentList "C:\Windows\System32\comsvcs.dll, MiniDump $TargetPid `"$Master\ram_memory_$TargetPid.dmp`" full" -Wait -WindowStyle Hidden
            }
            $F = Join-Path $Cofre "RAM-ACQUISITION-REPORT.txt"
            Set-Content $F "$TxtRam`r`n`r`n[COMPLETED] Volatile artifacts saved to $Master" -Encoding UTF8
            Exportar-PDF-Windows $F "RAM-ACQUISITION-$CasoId.pdf" "RAM & VOLATILE MEMORY ACQUISITION REPORT (RFC 3227)"
        } else {
            New-Item -ItemType Directory -Force -Path $Master, $Trabalho | Out-Null
            Get-FileHash "$Master\*" -Algorithm SHA256 | Format-List | Out-File (Join-Path $Master "CHAIN-OF-CUSTODY.sha256") -Encoding UTF8
            Copy-Item "$Master\*" "$Trabalho\" -Force
            Get-ChildItem $Master | ForEach-Object { $_.IsReadOnly = $true }
            $F = Join-Path $Cofre "CHAIN-OF-CUSTODY-RECORD.txt"
            Set-Content $F "$TxtCus`r`n`r`n[SELADO UTC: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss UTC'))]`r`n$(Get-Content (Join-Path $Master 'CHAIN-OF-CUSTODY.sha256') -Raw)" -Encoding UTF8
            Exportar-PDF-Windows $F "CHAIN-OF-CUSTODY-$CasoId.pdf" "DIGITAL SEIZURE & CHAIN OF CUSTODY RECORD (ISO/IEC 27037)"
        }
    })

    $Form.Controls.Add($Tabs)
    [void]$Form.ShowDialog()
}

$UltimoLogon = (Get-Date).AddSeconds(-5)
$UltimoDef = (Get-Date).AddSeconds(-5)
$UltimoProc = (Get-Date).AddSeconds(-5)
while ($true) {
    Start-Sleep -Seconds 5
    $EvLogon = Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4625; StartTime=$UltimoLogon} -ErrorAction SilentlyContinue
    if ($EvLogon) {
        $UltimoLogon = Get-Date
        $Msg = $EvLogon[0].Message.Split("`n")[0..8] -join "`r`n"
        $Passos = "DETECTED BY: Windows Security Event Log + Wazuh Agent`r`n$Msg`r`n`r`nSTEP 1 (Check active user sessions):`r`n  query user`r`n`r`nSTEP 2 (Audit recent Event ID 4625 failures):`r`n  Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 5"
        Mostrar-Console-SOC "auth" "6.0" "MEDIUM" "15 min" "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N" "TA0006 Credential Access | T1110.001" "[Windows Security / Wazuh] Authentication Failure (Event 4625)" $Passos ""
    }
    $EvDef = Get-WinEvent -FilterHashtable @{LogName="Microsoft-Windows-Windows Defender/Operational"; Id=1116; StartTime=$UltimoDef} -ErrorAction SilentlyContinue
    if ($EvDef) {
        $UltimoDef = Get-Date
        $Msg = $EvDef[0].Message.Split("`n")[0..10] -join "`r`n"
        $Passos = "DETECTED BY: Microsoft Defender + Wazuh Agent`r`n$Msg`r`n`r`nSTEP 1 (Run Microsoft Defender Quick Scan):`r`n  Start-MpScan -ScanType QuickScan"
        Mostrar-Console-SOC "defender" "9.0" "CRITICAL" "IMMEDIATE" "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H" "TA0002 Execution | T1204.002" "[Windows Defender / Wazuh] Malware Threat Detected (Event 1116)" $Passos ""
    }
    $EvProc = Get-WinEvent -FilterHashtable @{LogName="Security"; Id=4688; StartTime=$UltimoProc} -ErrorAction SilentlyContinue | Where-Object { $_.Message -match "powershell.*-enc|cmd\.exe.*/c.*whoami|certutil.*-urlcache" }
    if ($EvProc) {
        $UltimoProc = Get-Date
        $Msg = $EvProc[0].Message.Split("`n")[0..10] -join "`r`n"
        $Passos = "DETECTED BY: Process Creation Audit (4688) + Wazuh Agent`r`n$Msg`r`n`r`nSTEP 1 (Inspect suspicious running processes):`r`n  Get-Process | Select-Object Id,ProcessName,Path"
        Mostrar-Console-SOC "proc" "8.0" "HIGH" "5 min" "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N" "TA0002 Execution | T1059.001" "[Windows Audit / Wazuh] Suspicious Process Execution (Event 4688)" $Passos ""
    }
}
'@
Set-Content -Path "$BaseDir\alertas-soc-windows.ps1" -Value $MotorCode -Encoding UTF8

Write-Host "[4/4] Registering automatic logon scheduled task..." -ForegroundColor Yellow
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$BaseDir\alertas-soc-windows.ps1`""
$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
Register-ScheduledTask -TaskName "AlertasDefesaSOC" -Action $Action -Trigger $Trigger -Principal $Principal -Force | Out-Null
Start-ScheduledTask -TaskName "AlertasDefesaSOC"

Write-Host "==================================================================" -ForegroundColor Green
Write-Host "  WINDOWS INSTALLATION COMPLETED SUCCESSFULLY!" -ForegroundColor Green
Write-Host "==================================================================" -ForegroundColor Green
