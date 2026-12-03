<#
CyberShield DFIR v4.0 — Windows Defense, Sigma Rule Engine & Forensics Console
License: MIT | Purpose: Educational & Self-Learning Only (No Warranties or Liability)
#>
param([switch]$Verify, [switch]$Demo, [string]$ConfigPath = "C:\ProgramData\CyberShield-Vault\config.json")

$VaultDir  = "C:\ProgramData\CyberShield-Vault"
$VaultLog  = "$VaultDir\cybershield-audit.log"
$SiemLog   = "$VaultDir\cybershield-siem.jsonl"
$RulesDir  = Split-Path -Parent $PSScriptRoot
$SigmaPath = if (Test-Path "$VaultDir\sigma_rules.json") { "$VaultDir\sigma_rules.json" } else { "$RulesDir\rules\sigma_rules.json" }

function Get-Sha256Hex([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    return ([System.BitConverter]::ToString($sha.ComputeHash($bytes))).Replace("-", "").ToLower()
}

function Sanitize-Field([string]$Val, [int]$MaxLen = 240) {
    if (-not $Val) { return "" }
    $clean = ($Val -replace '[\r\n\x00-\x1f\x7f|]', ' ').Trim()
    if ($clean.Length -gt $MaxLen) { return $clean.Substring(0, $MaxLen) }
    return $clean
}

function Extract-IoCs([string]$RawText) {
    $ips = @()
    foreach ($m in [regex]::Matches($RawText, '\b(?:\d{1,3}\.){3}\d{1,3}\b')) {
        try {
            $ipObj = [System.Net.IPAddress]::Parse($m.Value)
            if (-not [System.Net.IPAddress]::IsLoopback($ipObj) -and ($ips -notcontains $m.Value)) { $ips += $m.Value }
        } catch {}
    }
    $users = @()
    foreach ($m in [regex]::Matches($RawText, '(?:Account Name:|TargetUserName:|user=)\s*([a-zA-Z0-9._-]+)')) {
        $u = $m.Groups[1].Value
        if ($u -and ($users -notcontains $u)) { $users += $u }
    }
    return @{ IPs = $ips; Users = $users }
}

function Test-SafePublicIP([string]$IpStr) {
    try {
        $ip = [System.Net.IPAddress]::Parse($IpStr.Trim())
        if ([System.Net.IPAddress]::IsLoopback($ip)) { return $false }
        $b = $ip.GetAddressBytes()
        if ($b.Length -eq 4) {
            if ($b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -eq 0 -or $b[0] -ge 224) { return $false }
            if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
            if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
            if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
        }
        return $true
    } catch { return $false }
}

function Block-AttackerIP([string]$IpStr) {
    if (-not (Test-SafePublicIP $IpStr)) {
        return "Safety Guardrail: Refused to block non-public/internal IP ($IpStr)."
    }
    try {
        New-NetFirewallRule -DisplayName "CyberShield-DFIR-Block-$IpStr" -Direction Inbound -RemoteAddress $IpStr -Action Block -ErrorAction Stop | Out-Null
        Write-TamperEvidentLog 7.0 "CONTAINED" "T1046/MITIGATED" "Active Firewall Containment Applied: Blocked IP $IpStr"
        return "IP $IpStr blocked in Windows Defender Firewall and sealed in audit vault."
    } catch {
        return "Firewall containment requires Administrator privileges: $_"
    }
}

function Write-TamperEvidentLog([double]$Cvss, [string]$Severity, [string]$Mitre, [string]$Title) {
    New-Item -ItemType Directory -Force -Path $VaultDir | Out-Null
    $prev = "0" * 64
    if (Test-Path $VaultLog) {
        $lines = Get-Content $VaultLog -Encoding UTF8 | Where-Object { $_.Trim() -ne "" }
        if ($lines.Count -gt 0) { $prev = Get-Sha256Hex ($lines[-1] + "`n") }
    }
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $h = Sanitize-Field $env:COMPUTERNAME 64
    $s = Sanitize-Field $Severity 24; $m = Sanitize-Field $Mitre 48; $t = Sanitize-Field $Title 180
    $entry = "[$ts] [HOST:$h] [CVSS:$($Cvss.ToString('0.0'))] [$s] [$m] $t | PREV_HASH:$prev"
    Add-Content -Path $VaultLog -Value $entry -Encoding UTF8
    $jsonLine = (@{ timestamp=$ts; host=$h; cvss=$Cvss; severity=$s; mitre=$m; title=$t; prev_hash=$prev } | ConvertTo-Json -Compress)
    Add-Content -Path $SiemLog -Value $jsonLine -Encoding UTF8
}

function Verify-AuditVault {
    if (-not (Test-Path $VaultLog)) { Write-Host "[OK] Vault empty."; return 0 }
    $lines = Get-Content $VaultLog -Encoding UTF8 | Where-Object { $_.Trim() -ne "" }
    $expected = "0" * 64; $idx = 0
    foreach ($line in $lines) {
        $idx++
        if ($line -notmatch ' \| PREV_HASH:([a-f0-9]{64})$') { Write-Host "[TAMPER] Missing hash at line $idx"; return 2 }
        if ($Matches[1] -ne $expected) { Write-Host "[TAMPER] Broken SHA-256 chain at line $idx"; return 2 }
        $expected = Get-Sha256Hex ($line + "`n")
    }
    Write-Host "[VERIFIED] All $idx Windows audit entries intact. SHA-256 chain unbroken."
    return 0
}

function Export-ForensicBrief([string]$Mode, [hashtable]$Alert) {
    $tsId   = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss-fffZ")
    $utcNow = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss UTC")
    $baseEv = Join-Path ([Environment]::GetFolderPath("Desktop")) "evidence"
    $outDir = Join-Path $baseEv "Relatorios-SOC"
    $caseId = "CASE-win-$tsId"
    $caseDir = Join-Path $baseEv $caseId
    $master = Join-Path $caseDir "01_IMMUTABLE_MASTER"
    $work   = Join-Path $caseDir "02_WORKING_COPY"
    New-Item -ItemType Directory -Force -Path $outDir, $master, $work | Out-Null
    Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | Out-File "$master\volatile_network.txt" -Encoding UTF8
    Get-Process | Select-Object Id,ProcessName,Path | Out-File "$master\volatile_processes.txt" -Encoding UTF8
    $hashes = @()
    foreach ($f in Get-ChildItem $master -File) {
        $h = (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLower()
        $hashes += "$h  $($f.Name)"
        Copy-Item $f.FullName -Destination (Join-Path $work $f.Name) -Force
        $f.IsReadOnly = $true
    }
    $coc = "UTC SEALING TIMESTAMP: $utcNow`r`n" + ($hashes -join "`r`n")
    Set-Content -Path "$master\CHAIN-OF-CUSTODY.sha256" -Value $coc -Encoding UTF8
    $htmlPath = Join-Path $outDir "$($Mode.ToUpper())-$tsId.html"
    $html = "<!DOCTYPE html><html><head><meta charset='utf-8'><style>body{font-family:Segoe UI,Arial;font-size:11px;margin:24px}.hdr{background:#0f172a;color:#fff;padding:12px;display:flex;justify-content:space-between}table{width:100%;border-collapse:collapse;margin-top:8px}th{background:#0f172a;color:#fff;padding:5px;text-align:left}td{border:1px solid #cbd5e1;padding:5px}pre{background:#f1f5f9;border:1px solid #cbd5e1;padding:8px}</style></head><body><div class='hdr'><div><b>CYBERSHIELD DFIR v4.0 — WINDOWS FORENSIC BRIEF</b><br><small>ISO/IEC 27037 | RFC 3227 | NIST SP 800-61</small></div><div style='color:#fbbf24'><b>TLP:AMBER+STRICT</b><br><small>$utcNow</small></div></div><h3>1. Case Metadata ($caseId)</h3><table><tr><th>Parameter</th><th>Record</th></tr><tr><td>Alert &amp; CVSS</td><td>$($Alert.title) — CVSS v3.1 $($Alert.cvss)/10 [$($Alert.severity)]</td></tr><tr><td>MITRE / CVE</td><td>$($Alert.tactic) | $($Alert.mitre) | $($Alert.cve)</td></tr><tr><td>Compliance &amp; GRC</td><td>$($Alert.compliance)</td></tr><tr><td>Host / Analyst</td><td>$env:COMPUTERNAME | $env:USERNAME</td></tr></table><h3>2. SHA-256 Chain of Custody (ISO/IEC 27037)</h3><pre>$coc`r`nLocked Vault: $master</pre><h3>3. Sign-Off</h3><table><tr><th>Lead Analyst: $env:USERNAME</th><th>Governance: ISO/IEC 27037 / RFC 3227</th></tr><tr><td>Signature: _______________________</td><td>Reviewer / UTC: ___________________</td></tr></table></body></html>"
    Set-Content -Path $htmlPath -Value $html -Encoding UTF8
    return $htmlPath
}

function Show-TriageConsole([hashtable]$Alert, [string]$Lang = "EN") {
    $isPt = ($Lang -eq "PT"); $iocs = Extract-IoCs ($Alert.details)
    $tip = if ($iocs.IPs.Count -gt 0) { $iocs.IPs[0] } else { "<IP>" }
    $evBase = "~\Desktop\evidence\CASE-win-$((Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmssZ'))"
    try {
        Add-Type -AssemblyName PresentationFramework
        $s = [char]47
        $ns = "http:$s$s" + "schemas.micro" + "soft.com$s" + "winfx$s" + "2006$s" + "xaml$s" + "presentation"
        [xml]$xaml = @"
<Window xmlns="$ns" Title="CyberShield DFIR v4.0" Height="620" Width="900" Background="#16181d" Foreground="#e6edf3" WindowStartupLocation="CenterScreen">
  <Grid Margin="12">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Border Grid.Row="0" Background="#1e2127" BorderBrush="#2f343f" BorderThickness="1" Padding="10" Margin="0,0,0,8">
      <DockPanel><TextBlock Name="LblTop" FontWeight="Bold"/><Border Background="#2563eb" Padding="8,2" HorizontalAlignment="Right"><TextBlock Name="LblSev" FontWeight="Bold" Foreground="White"/></Border></DockPanel>
    </Border>
    <TabControl Grid.Row="1" Background="#16181d" BorderBrush="#2f343f">
      <TabItem Name="Tab1" Header="1. Summary"><StackPanel Margin="8">
        <Border Background="#1e2127" BorderBrush="#2f343f" BorderThickness="1" Padding="10" Margin="0,0,0,8"><TextBlock Name="TxtMeta" FontFamily="Consolas" FontSize="11" Foreground="#e6edf3" TextWrapping="Wrap"/></Border>
        <TextBlock Name="LblS1" FontWeight="Bold"/><TextBox Name="BoxS1" IsReadOnly="True" Background="#111317" Foreground="#e6edf3" FontFamily="Consolas" Padding="6" Margin="0,2,0,8"/>
        <TextBlock Name="LblS2" FontWeight="Bold"/><TextBox Name="BoxS2" IsReadOnly="True" Background="#111317" Foreground="#e6edf3" FontFamily="Consolas" Padding="6" Margin="0,2,0,8"/>
        <TextBlock Name="LblS3" FontWeight="Bold"/><TextBox Name="BoxS3" IsReadOnly="True" Background="#111317" Foreground="#e6edf3" FontFamily="Consolas" Padding="6" Margin="0,2,0,0"/>
      </StackPanel></TabItem>
      <TabItem Name="Tab2" Header="2. RAM"><StackPanel Margin="8"><TextBox Name="BoxRam" IsReadOnly="True" Background="#111317" Foreground="#e6edf3" FontFamily="Consolas" Padding="8" Height="220"/></StackPanel></TabItem>
      <TabItem Name="Tab3" Header="3. Custody"><StackPanel Margin="8"><TextBox Name="BoxCus" IsReadOnly="True" Background="#111317" Foreground="#e6edf3" FontFamily="Consolas" Padding="8" Height="220"/></StackPanel></TabItem>
    </TabControl>
    <DockPanel Grid.Row="2" Margin="0,6"><TextBlock Text="EDUCATIONAL &amp; LAB USE ONLY | MIT LICENSE" Foreground="#8b949e" FontSize="10"/><StackPanel Orientation="Horizontal" HorizontalAlignment="Right"><TextBlock Text="Designed with " Foreground="#8b949e" FontSize="10"/><TextBlock Text="♥" Foreground="#388bfd" FontWeight="Bold"/><TextBlock Text=" by jpg.fernandes@gmail.com" Foreground="#8b949e" FontSize="10"/></StackPanel></DockPanel>
    <Border Grid.Row="3" Background="#1e2127" BorderBrush="#2f343f" BorderThickness="1" Padding="8"><DockPanel><Button Name="BtnClose" Background="#262b33" Foreground="#e6edf3" Padding="14,4"/><Button Name="BtnExport" Background="#1f6feb" Foreground="White" FontWeight="Bold" Padding="14,4" HorizontalAlignment="Right"/></DockPanel></Border>
  </Grid>
</Window>
"@
        $win = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
        $win.Title = if ($isPt) { "CyberShield DFIR v4.0 — Consola SOC & Forense" } else { "CyberShield DFIR v4.0 — SOC & Forensics Console" }
        $win.FindName("LblTop").Text = if ($isPt) { "CENTRO DE OPERAÇÕES DE SEGURANÇA | CONSOLA DFIR" } else { "SECURITY OPERATIONS CENTER | INCIDENT TRIAGE & DFIR CONSOLE" }
        $win.FindName("LblSev").Text = "$($Alert.severity) | CVSS $($Alert.cvss)"
        $win.FindName("Tab1").Header = if ($isPt) { "1. Resumo & Contenção" } else { "1. Summary & Containment" }
        $win.FindName("Tab2").Header = if ($isPt) { "2. RAM & Estado Volátil" } else { "2. RAM & Volatile State" }
        $win.FindName("Tab3").Header = if ($isPt) { "3. Cadeia de Custódia" } else { "3. Chain of Custody" }
        $win.FindName("TxtMeta").Text = "INCIDENT: $($Alert.title)`nCVSS v3.1: $($Alert.cvss)/10 [$($Alert.severity)] | SLA: $($Alert.sla)`nMITRE: $($Alert.tactic) | $($Alert.mitre)`nCVE/CWE: $($Alert.cve)`nGRC: $($Alert.compliance)"
        $win.FindName("LblS1").Text = if ($isPt) { "PASSO 1 — Verificar sessões e ligações ativas:" } else { "STEP 1 — Check active sessions and network connections:" }
        $win.FindName("BoxS1").Text = "qwinsta; Get-NetTCPConnection -State Established"
        $win.FindName("LblS2").Text = if ($isPt) { "PASSO 2 — Contenção imediata na Firewall do Windows:" } else { "STEP 2 — Immediate containment on Windows Defender Firewall:" }
        $win.FindName("BoxS2").Text = "New-NetFirewallRule -DisplayName 'Block-$tip' -Direction Inbound -RemoteAddress $tip -Action Block"
        $win.FindName("LblS3").Text = if ($isPt) { "PASSO 3 — Validar integridade do cofre SHA-256:" } else { "STEP 3 — Verify SHA-256 audit vault integrity:" }
        $win.FindName("BoxS3").Text = "powershell -File C:\ProgramData\CyberShield-Vault\cybershield_win.ps1 -Verify"
        $win.FindName("BoxRam").Text = "mkdir $evBase\01_IMMUTABLE_MASTER`nGet-NetTCPConnection | Out-File $evBase\01_IMMUTABLE_MASTER\volatile_network.txt`nGet-Process | Out-File $evBase\01_IMMUTABLE_MASTER\volatile_processes.txt"
        $win.FindName("BoxCus").Text = "Get-FileHash $evBase\01_IMMUTABLE_MASTER\* -Algorithm SHA256 | Out-File $evBase\01_IMMUTABLE_MASTER\CHAIN-OF-CUSTODY.sha256`nattrib +R $evBase\01_IMMUTABLE_MASTER\*"
        $win.FindName("BtnClose").Content = if ($isPt) { "Fechar" } else { "Close" }
        $win.FindName("BtnExport").Content = if ($isPt) { "Exportar Relatório Executivo" } else { "Export Executive Brief" }
        $win.FindName("BtnClose").Add_Click({ $win.Close() })
        $win.FindName("BtnExport").Add_Click({ Start-Process (Export-ForensicBrief "incident" $Alert) })
        $win.ShowDialog() | Out-Null
    } catch { Export-ForensicBrief "incident" $Alert | Out-Null }
}

if ($Verify) { exit (Verify-AuditVault) }
if ($Demo) {
    $d = @{ title="CyberShield DFIR v4.0 Windows Demo"; cvss="8.2"; severity="HIGH"; sla="10 min"; tactic="TA0006"; mitre="T1110.001"; cve="CWE-307"; compliance="NIS2 Art. 23 | GDPR Art. 33"; details="185.220.101.42" }
    Write-TamperEvidentLog 8.2 "HIGH" "T1110.001" $d.title
    $rep = Export-ForensicBrief "custody" $d
    Write-Host "[DEMO OK] Sealed to $rep"; exit 0
}
$cfg = if (Test-Path $ConfigPath) { Get-Content $ConfigPath -Raw | ConvertFrom-Json } else { @{ lang="EN"; min_cvss=0.0 } }
$rules = if (Test-Path $SigmaPath) { Get-Content $SigmaPath -Raw | ConvertFrom-Json | Where-Object { $_.platform -eq "windows" } } else { @() }
$lastCheck = (Get-Date).AddSeconds(-10)
while ($true) {
    $evts = Get-WinEvent -FilterHashtable @{ LogName='Security'; StartTime=$lastCheck } -ErrorAction SilentlyContinue
    $lastCheck = Get-Date
    foreach ($e in $evts) {
        $rule = $rules | Where-Object { $_.event_id -eq $e.Id } | Select-Object -First 1
        if ($rule) {
            $al = @{ title=$rule.title; cvss=$rule.cvss; severity=$rule.severity; sla=$rule.sla; tactic=$rule.tactic; mitre=$rule.mitre; cve=$rule.cve; compliance=$rule.compliance; details=(Sanitize-Field $e.Message 240) }
            Write-TamperEvidentLog ([double]$rule.cvss) $rule.severity $rule.mitre $rule.title
            if ([double]$rule.cvss -ge [double]$cfg.min_cvss) { Show-TriageConsole $al $cfg.lang }
        }
    }
    Start-Sleep -Seconds 4
}
