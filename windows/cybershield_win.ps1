<#
.SYNOPSIS
CyberShield DFIR v6.5 (Windows preview) — detection, tamper-evident audit vault and triage console.
License: MIT | Purpose: Educational & lab use only (provided as-is, no warranties or liability)

.DESCRIPTION
  -Monitor            Detection loop over the Security, System, PowerShell (4104) and Sysmon logs, a file integrity
                     check of the Startup folders and scheduled tasks, and local threat indicators (run by the SYSTEM
                     scheduled task; no GUI).
  -Intel              Show the local threat indicator feeds (%ProgramData%\CyberShield\intel; nothing is looked up online).
  -Verify             Verify the audit vault (chain, head and optional remote mirror).
  -List [-Index N]    List the N most recent queued alerts.
  -Triage [-Index N]  Open the triage console for the N-th most recent alert (run elevated, as yourself).
  -Demo               Open the console with a sample alert (nothing is written to the vault).
  -Block <IP>         Block a public IPv4/IPv6 address in Windows Defender Firewall and record it (Administrator).
  -VerifyReport <F>   Check a report against its .sha256 sidecar and the digest sealed in the vault (Administrator).
  -Coverage           MITRE ATT&CK coverage of the installed rules and how each detection was validated.
  -Volatile <DIR> [-Pcap N -ApprovedBy WHO -ApprovalRef REF]  Collect the volatile state most volatile first into DIR,
                     ideally an external disk (Administrator): sessions; ARP and DNS caches, routes, interfaces; a packet
                     capture with pktmon only with -Pcap and its approval (recorded as an exhibit; headers only); sessions, processes, services, drivers; kernel counters and security
                     state; event logs exported last. Each exhibit records what, from where, when, which tool, by whom,
                     its SHA-256 and where it is kept, and is read-only from the moment it is hashed.
  -Custody <CASE>    The chain of custody of a case: every exhibit, its integrity now, every movement, the vault entries.
  -CustodyTransfer <CASE> -To <DIR> -Purpose <TEXT>  Copy a case, check every file on arrival, record the movement.

Dot-sourcing the script (". .\cybershield_win.ps1") only loads the functions; nothing runs.
#>
[CmdletBinding()]
param(
    [switch]$Monitor, [switch]$Verify, [switch]$Demo, [switch]$Triage, [switch]$List, [switch]$Coverage, [switch]$Intel,
    [int]$Index = 1,
    [string]$Block = "",
    [string]$VerifyReport = "",
    [string]$Volatile = "", [int]$Pcap = 0, [string]$ApprovedBy = "", [string]$ApprovalRef = "",
    [string]$Custody = "", [string]$CustodyTransfer = "", [string]$To = "", [string]$Purpose = "",
    [string]$ConfigPath = ""
)

$CsVersion  = "6.5.2"
$CsVaultDir = if ($env:CYBERSHIELD_VAULT_DIR) { $env:CYBERSHIELD_VAULT_DIR } else { Join-Path $env:ProgramData "CyberShield-Vault" }
$CsRepoRules = Join-Path (Split-Path -Parent $PSScriptRoot) "rules\sigma_rules.json"
$CsGenesis  = "0" * 64
$CsUtf8     = New-Object System.Text.UTF8Encoding $false
$CsWindows  = @{}
$CsLastFire = @{}
$CsIntelDir = if ($env:CYBERSHIELD_INTEL_DIR) { $env:CYBERSHIELD_INTEL_DIR } else { Join-Path $env:ProgramData "CyberShield\intel" }
$CsIntel = @{}; $CsIntelStamp = $null; $CsIntelSeen = @{}
$CsIntelRepeatSec = 600
$CsFimEverySec = 60
$CsMissingLogs = @{}

# ------------------------------------------------------------------ helpers & configuration

function Get-CsPaths {
    $log = Join-Path $script:CsVaultDir "cybershield-audit.log"
    return @{
        Dir = $script:CsVaultDir; Log = $log; Head = "$log.head"
        Siem = Join-Path $script:CsVaultDir "cybershield-siem.jsonl"
        Alerts = Join-Path $script:CsVaultDir "cybershield-alerts.jsonl"
        Key = Join-Path $script:CsVaultDir ".vault.key"
        Rules = Join-Path $script:CsVaultDir "sigma_rules.json"
        Config = if ($ConfigPath) { $ConfigPath } else { Join-Path $script:CsVaultDir "config.json" }
    }
}

function Get-CsConfig {
    $cfg = @{ min_cvss = 0.0; net_log_dir = ""; tlp = "TLP:AMBER"; evidence_dir = "" }
    $p = (Get-CsPaths).Config
    if (Test-Path -LiteralPath $p) {
        try {
            $j = [System.IO.File]::ReadAllText($p, $script:CsUtf8) | ConvertFrom-Json
            foreach ($prop in $j.PSObject.Properties) { $cfg[$prop.Name] = $prop.Value }
        } catch { Write-Warning "Ignoring unreadable config: $_" }
    }
    return $cfg
}

function Sanitize-Field([string]$Val, [int]$MaxLen = 240) {
    if (-not $Val) { return "" }
    $clean = ($Val -replace '[\r\n\x00-\x1f\x7f|]', ' ').Trim()
    if ($clean.Length -gt $MaxLen) { return $clean.Substring(0, $MaxLen) }
    return $clean
}

function ConvertTo-HtmlSafe($Value) { return [System.Net.WebUtility]::HtmlEncode([string]$Value) }

function Get-UtcStamp([string]$Format = "yyyy-MM-ddTHH:mm:ssZ") { return (Get-Date).ToUniversalTime().ToString($Format) }

function Read-CsLines([string]$Path) {
    return @([System.IO.File]::ReadAllLines($Path, $script:CsUtf8) | Where-Object { $_.Trim() -ne "" })
}

function Get-CsVaultKey {
    $p = (Get-CsPaths).Key
    if (-not (Test-Path -LiteralPath $p)) { return @{ Key = $null; Status = "absent" } }
    try {
        $txt = [System.IO.File]::ReadAllText($p, $script:CsUtf8).Trim()
        if (-not $txt) { return @{ Key = $null; Status = "absent" } }
        return @{ Key = $script:CsUtf8.GetBytes($txt); Status = "ok" }
    } catch {
        return @{ Key = $null; Status = "denied" }   # access denied (method exceptions arrive wrapped)
    }
}

function Get-ChainDigest([string]$Line, [byte[]]$Key) {
    $bytes = $script:CsUtf8.GetBytes($Line + "`n")
    if ($Key) { $alg = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (,$Key) }
    else { $alg = [System.Security.Cryptography.SHA256]::Create() }
    try { return (-join ($alg.ComputeHash($bytes) | ForEach-Object { $_.ToString("x2") })) }
    finally { $alg.Dispose() }
}

function Get-Sha256Hex([string]$Text) { return Get-ChainDigest ($Text.TrimEnd("`n")) $null }

# ------------------------------------------------------------------ IoCs & containment

function Extract-IoCs([string]$RawText) {
    $ips = New-Object System.Collections.Generic.List[string]
    $cands = @([regex]::Matches([string]$RawText, '\b(?:\d{1,3}\.){3}\d{1,3}\b') | ForEach-Object { $_.Value })
    $cands += @([regex]::Matches([string]$RawText, '(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])') |
        ForEach-Object { $_.Value } | Where-Object { $_.Contains("::") -or ($_.Split(":").Count -eq 8) })
    foreach ($c in $cands) {
        $ip = $null
        if ([System.Net.IPAddress]::TryParse($c, [ref]$ip) -and -not [System.Net.IPAddress]::IsLoopback($ip) -and
            -not $ip.Equals([System.Net.IPAddress]::Any) -and -not $ip.Equals([System.Net.IPAddress]::IPv6Any)) {
            $s = $ip.ToString()
            if (-not $ips.Contains($s)) { $ips.Add($s) }
        }
    }
    $users = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches([string]$RawText, '(?:Account Name:|TargetUserName[:=]|(?<![A-Za-z])user=|for invalid user |for )\s*([a-zA-Z0-9._$-]+)')) {
        $u = $m.Groups[1].Value
        if ($u -and $u -ne "-" -and -not $u.EndsWith('$') -and -not $users.Contains($u)) { $users.Add($u) }
    }
    return @{ IPs = @($ips); Users = @($users) }
}

function Test-SafePublicIP([string]$IpStr) {
    $s = ([string]$IpStr).Trim()
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($s, [ref]$ip)) { return $false }
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and $s -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $false }
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 -and $ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    $b = $ip.GetAddressBytes()
    if ($b.Length -eq 4) {
        if ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -ge 224) { return $false }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }   # CGNAT 100.64/10
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
        if ($b[0] -eq 192 -and $b[1] -eq 0 -and ($b[2] -eq 0 -or $b[2] -eq 2)) { return $false }
        if ($b[0] -eq 198 -and ($b[1] -eq 18 -or $b[1] -eq 19)) { return $false }
        if ($b[0] -eq 198 -and $b[1] -eq 51 -and $b[2] -eq 100) { return $false }
        if ($b[0] -eq 203 -and $b[1] -eq 0 -and $b[2] -eq 113) { return $false }
        return $true
    }
    if ($ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or $ip.IsIPv6Multicast) { return $false }
    if (($b[0] -band 0xFE) -eq 0xFC) { return $false }                                  # ULA fc00::/7
    if ($b[0] -eq 0x20 -and $b[1] -eq 0x01 -and $b[2] -eq 0x0d -and $b[3] -eq 0xb8) { return $false }  # 2001:db8::/32
    return (($b[0] -band 0xE0) -eq 0x20)                                                # global unicast 2000::/3
}

function Test-CsAdmin {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        return (New-Object System.Security.Principal.WindowsPrincipal $id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }                 # not Windows (the tests on Linux)
}

function Block-AttackerIP([string]$IpStr) {
    if (-not (Test-SafePublicIP $IpStr)) {
        return @{ Ok = $false; Message = "Safety guardrail: refused to block a non-public or invalid address ($(Sanitize-Field $IpStr 64))." }
    }
    $ip = ([System.Net.IPAddress]::Parse($IpStr.Trim())).ToString()
    if (-not (Test-CsAdmin)) { return @{ Ok = $false; Message = "Containment needs an elevated PowerShell (Run as Administrator)." } }
    try {
        foreach ($dir in "Inbound", "Outbound") {
            New-NetFirewallRule -DisplayName "CyberShield-DFIR-Block-$ip-$dir" -Group "CyberShield DFIR" -Direction $dir `
                -RemoteAddress $ip -Action Block -ErrorAction Stop | Out-Null
        }
    } catch { return @{ Ok = $false; Message = "Containment failed: $_" } }
    Write-TamperEvidentLog 7.0 "CONTAINED" "M1037 Filter Network Traffic" "Firewall containment applied: blocked $ip (inbound and outbound)" | Out-Null
    return @{ Ok = $true; Message = "$ip blocked in Windows Defender Firewall (group 'CyberShield DFIR') and recorded in the audit vault." }
}

# ------------------------------------------------------------------ tamper-evident vault

function Invoke-CsLocked([scriptblock]$Action) {
    $mtx = $null
    try { $mtx = New-Object System.Threading.Mutex($false, "Global\CyberShieldDfirVault") }
    catch { $mtx = New-Object System.Threading.Mutex($false, "CyberShieldDfirVault") }
    $held = $false
    try {
        try { $held = $mtx.WaitOne(15000) }
        catch {
            $inner = $_.Exception
            while ($inner -and -not ($inner -is [System.Threading.AbandonedMutexException])) { $inner = $inner.InnerException }
            if ($inner) { $held = $true } else { throw }
        }
        if (-not $held) { throw "Timed out waiting for the vault lock." }
        return (& $Action)
    } finally {
        if ($held) { $mtx.ReleaseMutex() }
        $mtx.Dispose()
    }
}

function Write-CsHead([string]$Path, [int]$Count, [string]$Digest, [string]$Ts) {
    $tmp = "$Path.tmp"
    [System.IO.File]::WriteAllText($tmp, (@{ count = $Count; last_digest = $Digest; updated = $Ts } | ConvertTo-Json -Compress), $script:CsUtf8)
    if (Test-Path -LiteralPath $Path) { [System.IO.File]::Replace($tmp, $Path, [NullString]::Value) } else { [System.IO.File]::Move($tmp, $Path) }
}

function Read-CsHead([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $h = [System.IO.File]::ReadAllText($Path, $script:CsUtf8) | ConvertFrom-Json
        return @{ Entries = [int]$h.count; Last = [string]$h.last_digest }
    } catch { return $null }
}

function Write-TamperEvidentLog([double]$Cvss, [string]$Severity, [string]$Mitre, [string]$Title, [hashtable]$Alert = $null, [bool]$Queue = $true) {
    $p = Get-CsPaths
    New-Item -ItemType Directory -Force -Path $p.Dir | Out-Null
    $k = Get-CsVaultKey
    if ($k.Status -eq "denied") { throw "The vault key is readable by Administrators/SYSTEM only." }
    $ts = Get-UtcStamp
    $h = Sanitize-Field $env:COMPUTERNAME 64
    $s = Sanitize-Field $Severity 24; $m = Sanitize-Field $Mitre 48; $t = Sanitize-Field $Title 180
    $cv = $Cvss.ToString("0.0", [System.Globalization.CultureInfo]::InvariantCulture)

    $res = Invoke-CsLocked {
        $lines = @()
        if (Test-Path -LiteralPath $p.Log) { $lines = @(Read-CsLines $p.Log) }
        $prev = if ($lines.Count -gt 0) { Get-ChainDigest $lines[-1] $k.Key } else { $script:CsGenesis }
        $entry = "[$ts] [HOST:$h] [CVSS:$cv] [$s] [$m] $t | PREV_HASH:$prev"
        [System.IO.File]::AppendAllText($p.Log, "$entry`n", $script:CsUtf8)
        $digest = Get-ChainDigest $entry $k.Key
        Write-CsHead $p.Head ($lines.Count + 1) $digest $ts
        return @{ Entry = $entry; Prev = $prev; Digest = $digest }
    }

    $ruleId = if ($Alert) { [string]$Alert.id } else { $null }
    $json = [ordered]@{ timestamp = $ts; host = $h; rule_id = $ruleId; cvss = $Cvss; severity = $s; mitre = $m; title = $t; prev_hash = $res.Prev; entry_digest = $res.Digest }
    try { [System.IO.File]::AppendAllText($p.Siem, (($json | ConvertTo-Json -Compress) + "`n"), $script:CsUtf8) } catch { Write-Warning "SIEM export failed: $_" }
    if ($Alert -and $Queue) {
        $q = [ordered]@{}
        foreach ($key in $Alert.Keys) { $v = $Alert[$key]; if ($v -is [string] -or $v -is [ValueType]) { $q[$key] = $v } }
        $q.timestamp = $ts; $q.host = $h; $q.entry_digest = $res.Digest
        try { [System.IO.File]::AppendAllText($p.Alerts, (($q | ConvertTo-Json -Compress) + "`n"), $script:CsUtf8) } catch { Write-Warning "Alert queue write failed: $_" }
    }
    $cfg = Get-CsConfig
    if ($cfg.net_log_dir) {
        try { [System.IO.File]::AppendAllText((Join-Path $cfg.net_log_dir "cybershield-$h-audit.log"), "$($res.Entry)`n", $script:CsUtf8) }
        catch { Write-Warning "Remote mirror write failed: $_" }
    }
    return $res.Entry
}

function Test-CsVault {
    # Returns @{ Code = 0 intact | 2 tampering | 3 cannot verify; Message }
    $p = Get-CsPaths
    $k = Get-CsVaultKey
    if ($k.Status -eq "denied") { return @{ Code = 3; Message = "[UNVERIFIED] The vault key is readable by Administrators only. Run elevated." } }
    $head = Read-CsHead $p.Head
    if (-not (Test-Path -LiteralPath $p.Log)) {
        if ($head -and $head.Entries -gt 0) { return @{ Code = 2; Message = "[TAMPER] Audit log is missing but the head records $($head.Entries) entries." } }
        return @{ Code = 0; Message = "[OK] Vault is empty and ready." }
    }
    try { $lines = @(Read-CsLines $p.Log) } catch { return @{ Code = 3; Message = "[UNVERIFIED] No read access to the audit log. Run elevated." } }
    $expected = $script:CsGenesis; $idx = 0
    foreach ($line in $lines) {
        $idx++
        if ($line -notmatch ' \| PREV_HASH:([a-f0-9]{64})$') { return @{ Code = 2; Message = "[TAMPER] Missing chain value at line $idx." } }
        if ($Matches[1] -ne $expected) { return @{ Code = 2; Message = "[TAMPER] Broken chain at line $idx." } }
        $expected = Get-ChainDigest $line $k.Key
    }
    if ($lines.Count -gt 0 -or $head) {
        if (-not $head) { return @{ Code = 2; Message = "[TAMPER] Head file missing or unreadable: removal of the newest entries cannot be ruled out." } }
        if ($head.Entries -ne $lines.Count -or $head.Last -ne $expected) {
            return @{ Code = 2; Message = "[TAMPER] The log has $($lines.Count) entries but the head records $($head.Entries): entries were removed or written outside CyberShield." }
        }
    }
    $note = ""
    $cfg = Get-CsConfig
    if ($cfg.net_log_dir) {
        $mp = Join-Path $cfg.net_log_dir "cybershield-$(Sanitize-Field $env:COMPUTERNAME 64)-audit.log"
        try {
            $remote = @(Read-CsLines $mp)
            $local = New-Object System.Collections.Generic.HashSet[string] (,[string[]]$lines)
            $i = 0
            foreach ($r in $remote) { $i++; if (-not $local.Contains($r)) { return @{ Code = 2; Message = "[TAMPER] Remote mirror line $i is missing from the local vault." } } }
            $note = " Remote mirror cross-checked ($($remote.Count) entries)."
        } catch { $note = " Remote mirror not reachable: cross-check skipped." }
    }
    $mode = if ($k.Key) { "HMAC-SHA256" } else { "plain SHA-256, no key: anyone with write access could rebuild the chain" }
    return @{ Code = 0; Message = "[VERIFIED] All $($lines.Count) audit entries intact ($mode).$note" }
}

function Verify-AuditVault {
    $r = Test-CsVault
    Write-Host $r.Message
    return $r.Code
}

# ------------------------------------------------------------------ detection

function Get-CsRules {
    $p = Get-CsPaths
    $src = if (Test-Path -LiteralPath $p.Rules) { $p.Rules } elseif (Test-Path -LiteralPath $script:CsRepoRules) { $script:CsRepoRules } else { $null }
    if (-not $src) { Write-Warning "No detection rules found; nothing will be detected."; return @() }
    # ForEach-Object unrolls the array: Windows PowerShell 5.1 passes a JSON array down the pipeline as ONE object
    return @([System.IO.File]::ReadAllText($src, $script:CsUtf8) | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.platform -eq "windows" })
}

function Get-CsEventFields($WinEvent) {
    # EventData fields (TargetUserName, IpAddress, SubjectUserSid, ...): language-independent, unlike the message text.
    $fields = @{}
    try {
        $xml = [xml]$WinEvent.ToXml()
        foreach ($d in @($xml.Event.EventData.Data)) {
            if ($d -is [System.Xml.XmlElement] -and $d.GetAttribute("Name")) { $fields[$d.GetAttribute("Name")] = [string]$d.InnerText }
        }
        # Some events (104 log cleared) keep their data under UserData/<Name>/<Field>, not EventData.
        $ud = $xml.Event.UserData
        if ($ud -and $ud.FirstChild) {
            foreach ($c in @($ud.FirstChild.ChildNodes)) {
                if ($c -is [System.Xml.XmlElement] -and -not $fields.ContainsKey($c.LocalName)) { $fields[$c.LocalName] = [string]$c.InnerText }
            }
        }
    } catch {}
    return $fields
}

function Format-CsEventDetails([int]$EventId, [hashtable]$Fields, [string]$Message) {
    $parts = @("EventID=$EventId")
    foreach ($k in "TargetUserName", "TargetDomainName", "IpAddress", "IpPort", "WorkstationName", "LogonType",
                   "SubjectUserName", "SubjectUserSid", "SubjectDomainName", "Status", "SubStatus",
                   "ServiceName", "ImagePath", "AccountName", "Channel", "Image", "CommandLine", "ParentImage", "User",
                   "DestinationIp", "DestinationPort", "Category", "Change", "Path", "Indicator", "Kind", "Feed", "Source") {
        if ($Fields -and $Fields.ContainsKey($k) -and $Fields[$k] -and $Fields[$k] -ne "-") {
            $v = [string]$Fields[$k]
            if ($v.Length -gt 120) { $v = $v.Substring(0, 120) + "..." }
            $parts += "$k=$v"
        }
    }
    if ($Fields -and $Fields.ContainsKey("ScriptBlockText") -and $Fields["ScriptBlockText"]) {
        $sb = ([string]$Fields["ScriptBlockText"]) -replace '\s+', ' '
        $parts += "ScriptBlock=" + $sb.Substring(0, [Math]::Min(160, $sb.Length))
    }
    if ($parts.Count -eq 1 -and $Message) { $parts += ($Message -split "`r?`n")[0] }
    return (Sanitize-Field ($parts -join " ") 240)
}

function Test-CsFieldCondition($Condition, [hashtable]$Fields) {
    # Sigma string matching is case-insensitive.
    $name = [string]$Condition.field
    if (-not $Fields -or -not $Fields.ContainsKey($name)) { return $false }
    $v = [string]$Fields[$name]
    $cmp = [System.StringComparison]::OrdinalIgnoreCase
    foreach ($want in @($Condition.values)) {
        $w = [string]$want
        switch ([string]$Condition.op) {
            "equals"     { if ([string]::Equals($v, $w, $cmp)) { return $true } }
            "contains"   { if ($v.IndexOf($w, $cmp) -ge 0) { return $true } }
            "startswith" { if ($v.StartsWith($w, $cmp)) { return $true } }
            "endswith"   { if ($v.EndsWith($w, $cmp)) { return $true } }
        }
    }
    return $false
}

function Test-CsRuleKeywords($Rule, [string]$Message, [hashtable]$Fields = @{}) {
    # Compiled Sigma: keyword lists (OR inside, AND between, case-insensitive) and field selections (AND inside).
    $cmp = [System.StringComparison]::OrdinalIgnoreCase
    foreach ($group in @($Rule.keyword_groups)) {
        if ($null -eq $group) { continue }
        $hit = $false
        foreach ($k in @($group)) { if ($k -and $Message.IndexOf([string]$k, $cmp) -ge 0) { $hit = $true; break } }
        if (-not $hit) { return $false }
    }
    foreach ($k in @($Rule.keywords_exclude)) { if ($k -and $Message.IndexOf([string]$k, $cmp) -ge 0) { return $false } }
    foreach ($sel in @($Rule.field_selections)) {
        if ($null -eq $sel) { continue }
        $all = $true
        foreach ($c in @($sel.conditions)) { if (-not (Test-CsFieldCondition $c $Fields)) { $all = $false; break } }
        if ([bool]$sel.negate -eq $all) { return $false }
    }
    # Hand-written rules: regex and case-sensitive keywords on the rendered message.
    if ($Rule.pattern -and $Message -cnotmatch [string]$Rule.pattern) { return $false }
    foreach ($k in @($Rule.keywords_all)) { if ($k -and -not $Message.Contains([string]$k)) { return $false } }
    $any = @($Rule.keywords_any | Where-Object { $_ })
    if ($any.Count -gt 0 -and -not ($any | Where-Object { $Message.Contains([string]$_) })) { return $false }
    foreach ($k in @($Rule.keywords_none)) { if ($k -and $Message.Contains([string]$k)) { return $false } }
    return $true
}

function ConvertTo-CsAlert($Rule, [string]$Message, [string]$Source = "Security", [hashtable]$Fields = @{}) {
    $cwe = if ($Rule.cwe) { $Rule.cwe } else { $Rule.cve }
    return @{
        id = [string]$Rule.id; title = [string]$Rule.title; cvss = [double]$Rule.cvss; severity = [string]$Rule.severity
        sla = [string]$Rule.sla; tactic = [string]$Rule.tactic; mitre = [string]$Rule.mitre; cwe = [string]$cwe
        compliance = [string]$Rule.compliance; event_id = [int]$Rule.event_id; source = $Source
        details = (Sanitize-Field $Message 240); threshold = $Rule.threshold; suppress_sec = $Rule.suppress_sec
        group_by = $Rule.group_by; fields = $Fields
        falsepositives = (@($Rule.falsepositives) | Where-Object { $_ }) -join "; "
    }
}

function Submit-CsCorrelation([hashtable]$Alert, [datetime]$Now = (Get-Date)) {
    $thr = $Alert.threshold
    $count = if ($thr -and $thr.count) { [int]$thr.count } else { 1 }
    $window = if ($thr -and $thr.window_sec) { [double]$thr.window_sec } else { 60 }
    $iocs = Extract-IoCs $Alert.details
    $groupBy = if ($thr -and $thr.group_by) { [string]$thr.group_by } else { [string]$Alert.group_by }
    $group = "*"
    if ($groupBy -eq "ip") { $group = if ($iocs.IPs.Count) { $iocs.IPs[0] } else { "-" } }
    if ($groupBy -eq "user") { $group = if ($iocs.Users.Count) { $iocs.Users[0] } else { "-" } }
    $gf = if ($thr) { [string]$thr.group_by_field } else { "" }
    if ($gf -and $Alert.fields -and $Alert.fields.ContainsKey($gf) -and $Alert.fields[$gf]) { $group = [string]$Alert.fields[$gf] }
    $key = "$($Alert.id)|$group"
    if ($count -gt 1) {
        if (-not $script:CsWindows.ContainsKey($key)) { $script:CsWindows[$key] = New-Object System.Collections.Generic.List[datetime] }
        $q = $script:CsWindows[$key]
        $q.Add($Now)
        $expired = { param($t) ($Now - $t).TotalSeconds -gt $window }.GetNewClosure()
        $q.RemoveAll([Predicate[datetime]]$expired) | Out-Null
        if ($q.Count -lt $count) { return $null }
        $q.Clear()
        $Alert = $Alert.Clone()
        $Alert.occurrences = $count
        $Alert.details = Sanitize-Field "$count events within $([int]$window)s (group: $group). Last: $($Alert.details)" 240
    }
    $sup = if ($Alert.suppress_sec) { [double]$Alert.suppress_sec } else { 0 }
    if ($sup -gt 0) {
        if ($script:CsLastFire.ContainsKey($key) -and ($Now - $script:CsLastFire[$key]).TotalSeconds -lt $sup) { return $null }
        $script:CsLastFire[$key] = $Now
    }
    return $Alert
}

function Invoke-CsProcessAlert($Cfg, [hashtable]$Alert) {
    $queue = ([double]$Alert.cvss -ge [double]$Cfg.min_cvss)
    Write-TamperEvidentLog ([double]$Alert.cvss) $Alert.severity $Alert.mitre $Alert.title $Alert $queue | Out-Null
}

# ------------------------------------------------------------------ channels, local threat indicators, file integrity (v6.5)

function Get-CsRuleChannel($Rule) { if ($Rule.logsource) { return [string]$Rule.logsource } else { return "Security" } }

function Find-CsMatchingRule($Rules, [string]$Channel, [int]$EventId, [string]$Message, [hashtable]$Fields) {
    return $Rules | Where-Object { (Get-CsRuleChannel $_) -eq $Channel -and [int]$_.event_id -eq $EventId -and (Test-CsRuleKeywords $_ $Message $Fields) } |
        Sort-Object -Property @{ Expression = { [double]$_.cvss }; Descending = $true } | Select-Object -First 1   # most severe wins
}

function Get-CsIndicatorKind([string]$Value) {
    $v = $Value.Trim()
    $ip = $null
    if ($v -match '^\d{1,3}(\.\d{1,3}){3}$' -and [System.Net.IPAddress]::TryParse($v, [ref]$ip)) { return "ipv4" }
    if ($v.Contains(":") -and $v -match '^[0-9A-Fa-f:]+$' -and [System.Net.IPAddress]::TryParse($v, [ref]$ip)) { return "ipv6" }
    if ($v -match '^[0-9A-Fa-f]{64}$') { return "sha256" }
    if ($v -match '^[0-9A-Fa-f]{40}$') { return "sha1" }
    if ($v -match '^[0-9A-Fa-f]{32}$') { return "md5" }
    if ($v -match '^(?i)https?://\S+$') { return "url" }
    if ($v -match '^(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$' -and $v -notmatch '^[\d.]+$') { return "domain" }
    return $null
}

function Read-CsIndicators([string]$Dir) {
    # Feeds placed on this computer only: *.txt (one indicator per line, '#' comments) and STIX 2.1 bundles (*.json) whose
    # patterns are equality comparisons joined by OR. Nothing is fetched or looked up online (GDPR art. 5(1)(c)).
    $found = @{}
    if (-not (Test-Path -LiteralPath $Dir)) { return $found }
    $eq = '\[\s*([a-zA-Z0-9-]+):([a-zA-Z0-9_.'']+(?:\.''[^'']+'')?)\s*=\s*''((?:[^''\\]|\\.)*)''\s*\]'
    foreach ($f in @(Get-ChildItem -LiteralPath $Dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in ".txt", ".json" } | Sort-Object Name)) {
        $feed = [System.IO.Path]::GetFileNameWithoutExtension($f.Name)
        $values = @()
        try {
            if ($f.Extension -eq ".txt") {
                foreach ($line in [System.IO.File]::ReadAllLines($f.FullName)) {
                    $v = (($line -split '#', 2)[0] -split ',', 2)[0].Trim()
                    if ($v) { $values += $v }
                }
            } else {
                $b = [System.IO.File]::ReadAllText($f.FullName, $script:CsUtf8) | ConvertFrom-Json
                foreach ($o in @($b.objects)) {
                    if ($o.type -ne "indicator" -or $o.revoked) { continue }
                    $pat = [string]$o.pattern
                    if (($o.pattern_type -and $o.pattern_type -ne "stix") -or $pat -match '\bAND\b|\bFOLLOWEDBY\b|!=|\bMATCHES\b|\bLIKE\b') { continue }
                    $ms = [regex]::Matches($pat, $eq)
                    $got = @()
                    foreach ($m in $ms) {
                        $obj = $m.Groups[1].Value.ToLower(); $path = $m.Groups[2].Value.ToLower(); $val = $m.Groups[3].Value -replace "\\'", "'"
                        if ($obj -in "ipv4-addr", "ipv6-addr", "domain-name", "url" -and $path -eq "value") { $got += $val }
                        elseif ($obj -eq "file" -and $path -match "^hashes\.'?(sha-?256|sha-?1|md5)'?$") { $got += $val }
                        else { $got = @(); break }
                    }
                    $values += $got
                }
            }
        } catch { Write-Warning "[cybershield] intel feed $($f.Name) not read: $_"; continue }
        foreach ($v in $values) {
            $kind = Get-CsIndicatorKind $v
            if (-not $kind) { continue }
            $key = if ($kind -eq "url") { $v.Trim() } elseif ($kind -eq "ipv6") { ([System.Net.IPAddress]::Parse($v.Trim())).ToString() } else { $v.Trim().ToLower() }
            if (-not $found.ContainsKey($key)) { $found[$key] = @($kind, $feed) }
        }
    }
    return $found
}

function Update-CsIndicators($Cfg) {
    $on = -not ($Cfg.ContainsKey("intel_enabled") -and $Cfg.intel_enabled -eq $false)
    $stamp = "$on|" + ((@(Get-ChildItem -LiteralPath $script:CsIntelDir -File -ErrorAction SilentlyContinue |
        ForEach-Object { "$($_.Name):$($_.LastWriteTimeUtc.Ticks)" }) -join ";"))
    if ($stamp -ne $script:CsIntelStamp) {
        $script:CsIntelStamp = $stamp
        $script:CsIntel = if ($on) { Read-CsIndicators $script:CsIntelDir } else { @{} }
    }
}

function Find-CsIndicators([string]$Text, [hashtable]$Indicators) {
    $hits = New-Object System.Collections.Generic.List[object]
    if (-not $Indicators -or $Indicators.Count -eq 0 -or -not $Text) { return @() }
    $seen = @{}
    $try = {
        param($v)
        if ($Indicators.ContainsKey($v) -and -not $seen.ContainsKey($v)) {
            $seen[$v] = 1
            $hits.Add([pscustomobject]@{ V = $v; K = $Indicators[$v][0]; F = $Indicators[$v][1] })
        }
    }
    foreach ($ip in (Extract-IoCs $Text).IPs) { & $try $ip }
    foreach ($m in [regex]::Matches($Text, '\b(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})\b')) { & $try $m.Value.ToLower() }
    foreach ($m in [regex]::Matches($Text, '(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b')) {
        $labels = $m.Value.ToLower().Split(".")
        for ($i = 0; $i -lt $labels.Count - 1; $i++) { & $try (($labels[$i..($labels.Count - 1)]) -join ".") }
    }
    foreach ($m in [regex]::Matches($Text, '(?i)\bhttps?://[^\s"''<>]{3,2000}')) { & $try ($m.Value.TrimEnd('.', ',', ';', ')', ']')) }
    return $hits.ToArray()
}

function Invoke-CsSyntheticEvent($Rules, $Cfg, [int]$EventId, [hashtable]$Fields, [string]$Message) {
    # The monitor's own findings (integrity changes, indicator matches) go through the same rules as Windows events.
    $rule = Find-CsMatchingRule $Rules "CyberShield" $EventId $Message $Fields
    if (-not $rule) { return $null }
    $al = Submit-CsCorrelation (ConvertTo-CsAlert $rule (Format-CsEventDetails $EventId $Fields $Message) "CyberShield/$EventId" $Fields)
    if ($al) { Invoke-CsProcessAlert $Cfg $al }
    return $al
}

function Invoke-CsIntelCheck($Rules, $Cfg, [string]$Source, [string]$Text, [datetime]$Now = (Get-Date)) {
    $out = @()
    foreach ($h in (Find-CsIndicators $Text $script:CsIntel)) {
        $key = "$($h.V)|$Source"
        if ($script:CsIntelSeen.ContainsKey($key) -and ($Now - $script:CsIntelSeen[$key]).TotalSeconds -lt $script:CsIntelRepeatSec) { continue }
        $script:CsIntelSeen[$key] = $Now
        $f = @{ Category = "intel"; Indicator = $h.V; Kind = $h.K; Feed = $h.F; Source = $Source }
        $out += Invoke-CsSyntheticEvent $Rules $Cfg 1 $f "cybershield-intel: MATCH type=$($h.K) value=$($h.V) feed=$($h.F) source=$Source"
    }
    return $out
}

function Get-CsFimTargets {
    $t = @(@{ Path = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\StartUp"; Category = "startup" })
    foreach ($u in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive "Users") -Directory -ErrorAction SilentlyContinue)) {
        $t += @{ Path = Join-Path $u.FullName "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"; Category = "startup" }
    }
    $t += @{ Path = Join-Path $env:SystemRoot "System32\Tasks"; Category = "task" }
    return $t
}

function Get-CsFimSnapshot($Targets, [hashtable]$Previous = @{}) {
    # path -> "category|length|ticks|sha256"; a file whose length and time did not change keeps its previous hash.
    $snap = @{}
    foreach ($t in $Targets) {
        if (-not (Test-Path -LiteralPath $t.Path)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $t.Path -File -Recurse -Force -ErrorAction SilentlyContinue)) {
            if ($f.Name -eq "desktop.ini") { continue }
            $stat = "$($t.Category)|$($f.Length)|$($f.LastWriteTimeUtc.Ticks)"
            $old = $Previous[$f.FullName]
            if ($old -and $old.StartsWith("$stat|")) { $snap[$f.FullName] = $old; continue }
            $h = try { (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { "unreadable" }
            $snap[$f.FullName] = "$stat|$h"
        }
    }
    return $snap
}

function Compare-CsFim([hashtable]$Old, [hashtable]$New) {
    $changes = @()
    foreach ($p in $New.Keys) {
        if (-not $Old.ContainsKey($p)) { $changes += @{ Change = "CREATED"; Path = $p; Category = ($New[$p] -split '\|')[0] } }
        elseif (($Old[$p] -split '\|')[3] -ne ($New[$p] -split '\|')[3]) { $changes += @{ Change = "MODIFIED"; Path = $p; Category = ($New[$p] -split '\|')[0] } }
    }
    foreach ($p in $Old.Keys) {
        if (-not $New.ContainsKey($p)) { $changes += @{ Change = "REMOVED"; Path = $p; Category = ($Old[$p] -split '\|')[0] } }
    }
    return @($changes | Sort-Object { $_.Path })
}

function Get-CsFimBaselinePath { return Join-Path $script:CsVaultDir "fim-baseline.json" }

function Read-CsFimBaseline {
    $p = Get-CsFimBaselinePath
    $h = @{}
    if (Test-Path -LiteralPath $p) {
        try { ([System.IO.File]::ReadAllText($p, $script:CsUtf8) | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $h[$_.Name] = [string]$_.Value } } catch {}
    }
    return $h
}

function Invoke-CsFimScan($Rules, $Cfg, $Targets = $null) {
    # The baseline is kept in the vault folder: a change made while the monitor was stopped is reported when it starts.
    $old = Read-CsFimBaseline
    $new = Get-CsFimSnapshot $(if ($Targets) { $Targets } else { Get-CsFimTargets }) $old
    $first = -not (Test-Path -LiteralPath (Get-CsFimBaselinePath))
    $alerts = @()
    if (-not $first) {
        foreach ($c in (Compare-CsFim $old $new)) {
            $f = @{ Category = $c.Category; Change = $c.Change; Path = $c.Path }
            $alerts += Invoke-CsSyntheticEvent $Rules $Cfg 2 $f "cybershield-fim: $($c.Change) category=$($c.Category) path=$($c.Path)"
        }
    }
    [System.IO.File]::WriteAllText((Get-CsFimBaselinePath), ($new | ConvertTo-Json -Compress), $script:CsUtf8)
    return $alerts
}

function Invoke-CsMonitor {
    $cfg = Get-CsConfig; $rules = @(Get-CsRules); $loaded = Get-Date; $lastFim = [datetime]::MinValue
    $last = @{}
    $channels = @($rules | ForEach-Object { Get-CsRuleChannel $_ } | Where-Object { $_ -ne "CyberShield" } | Select-Object -Unique)
    foreach ($ch in $channels) {
        $newest = Get-WinEvent -LogName $ch -MaxEvents 1 -ErrorAction SilentlyContinue
        $last[$ch] = if ($newest) { [long]$newest.RecordId } else { 0 }
    }
    Update-CsIndicators $cfg
    Write-Host "[cybershield] monitor $script:CsVersion started with $($rules.Count) rules on: $($channels -join ', ')."
    while ($true) {
        try {
            if (((Get-Date) - $loaded).TotalSeconds -ge 30) { $cfg = Get-CsConfig; $rules = @(Get-CsRules); $loaded = Get-Date; Update-CsIndicators $cfg }
            foreach ($ch in $channels) {
                if (-not (Get-WinEvent -ListLog $ch -ErrorAction SilentlyContinue)) {
                    if (-not $script:CsMissingLogs.ContainsKey($ch)) {
                        $script:CsMissingLogs[$ch] = 1
                        Write-Warning "[cybershield] log '$ch' is not on this computer: its rules are inactive (Sysmon is optional)."
                    }
                    continue
                }
                $chRules = @($rules | Where-Object { (Get-CsRuleChannel $_) -eq $ch })
                $ids = @($chRules | Where-Object { $_.event_id } | ForEach-Object { [int]$_.event_id } | Select-Object -Unique)
                $newest = Get-WinEvent -LogName $ch -MaxEvents 1 -ErrorAction SilentlyContinue
                if ($newest -and [long]$newest.RecordId -lt $last[$ch]) { $last[$ch] = 0 }   # log was cleared and numbering restarted
                $byIds = ($ids | ForEach-Object { "EventID=$_" }) -join " or "
                # With indicators loaded every new event is read (an indicator can be in any event); otherwise only the rules' IDs.
                $xp = if ($script:CsIntel.Count -gt 0) { "*[System[EventRecordID>$($last[$ch])]]" } else { "*[System[($byIds) and EventRecordID>$($last[$ch])]]" }
                if (-not $byIds -and $script:CsIntel.Count -eq 0) { continue }
                $evts = @(Get-WinEvent -LogName $ch -FilterXPath $xp -MaxEvents 2000 -ErrorAction SilentlyContinue | Sort-Object RecordId)
                foreach ($e in $evts) {
                    if ([long]$e.RecordId -gt $last[$ch]) { $last[$ch] = [long]$e.RecordId }
                    $msg = [string]$e.Message
                    $fields = Get-CsEventFields $e
                    if ($script:CsIntel.Count -gt 0) {
                        Invoke-CsIntelCheck $rules $cfg "$ch/$($e.Id)" ("$msg " + (($fields.Values | ForEach-Object { [string]$_ }) -join " ")) | Out-Null
                    }
                    $rule = Find-CsMatchingRule $chRules $ch $e.Id $msg $fields
                    if (-not $rule) { continue }
                    $al = Submit-CsCorrelation (ConvertTo-CsAlert $rule (Format-CsEventDetails $e.Id $fields $msg) "$ch/$($e.Id)" $fields)
                    if ($al) { Invoke-CsProcessAlert $cfg $al }
                }
            }
            if (((Get-Date) - $lastFim).TotalSeconds -ge $script:CsFimEverySec) { Invoke-CsFimScan $rules $cfg | Out-Null; $lastFim = Get-Date }
        } catch { Write-Warning "[cybershield] loop error: $_" }
        Start-Sleep -Seconds 4
    }
}

function Show-CsIntel {
    $cfg = Get-CsConfig
    $ind = Read-CsIndicators $script:CsIntelDir
    $kinds = $ind.Values | Group-Object { $_[0] } | ForEach-Object { "$($_.Count) $($_.Name)" }
    $on = -not ($cfg.ContainsKey("intel_enabled") -and $cfg.intel_enabled -eq $false)
    Write-Host ("THREAT INDICATORS (local feeds only, nothing looked up online): matching {0}; {1} indicator(s) in {2}{3}" -f
        $(if ($on) { "ON" } else { "OFF" }), $ind.Count, $script:CsIntelDir, $(if ($kinds) { ": " + ($kinds -join ", ") } else { "" }))
    if ($ind.Count -eq 0) { Write-Host "Put feeds there: one indicator per line in a .txt file (IP, domain, URL, MD5/SHA-1/SHA-256), or a STIX 2.1 bundle (.json)." }
}

function Get-CsAlerts([int]$Count = 10) {
    $p = (Get-CsPaths).Alerts
    if (-not (Test-Path -LiteralPath $p)) { return @() }
    $lines = @(Read-CsLines $p)
    $take = [Math]::Min([Math]::Max($Count, 1), $lines.Count)
    $out = @()
    for ($i = $lines.Count - 1; $i -ge $lines.Count - $take; $i--) {
        try {
            $o = $lines[$i] | ConvertFrom-Json
            $h = @{}; foreach ($prop in $o.PSObject.Properties) { $h[$prop.Name] = $prop.Value }
            $out += , $h
        } catch {}
    }
    return $out
}

# ------------------------------------------------------------------ evidence & reports

function Get-CsEvidenceBase($Cfg) {
    if ($env:CYBERSHIELD_EVIDENCE_DIR) { return $env:CYBERSHIELD_EVIDENCE_DIR }
    if ($Cfg -and $Cfg.evidence_dir) { return [string]$Cfg.evidence_dir }
    return (Join-Path ([Environment]::GetFolderPath("Desktop")) "evidence")
}

# ------------------------------------------------------------------ evidence: order of volatility and chain of custody (v7.0)
# The same procedure as the Linux engine: the volatile state collected most volatile first (ISO/IEC 27037:2012 6.8;
# RFC 3227 Section 2.1 applied to the network; NIST SP 800-86 5.2.1), each exhibit hashed the moment it is written and
# recorded with what, from where, when, with which tool, by whom, its SHA-256 and where it is kept (NIST SP 800-86 3.1.2;
# ISO/IEC 27037:2012 6.1); every later movement in CUSTODY.log. Works in Windows PowerShell 5.1 and PowerShell 7.

$CsPcapMaxSeconds = 600
$CsDenyChange = "*S-1-1-0:(DE,WD,AD,WEA,WA)"   # Everyone: no delete, write, append or attribute change; reading stays allowed
$CsPcapSnapLen = 128          # bytes kept per packet: headers, not content (GDPR Art. 5(1)(c))
$CsAcqColumns = @("exhibit", "utc", "file", "bytes", "sha256", "command", "collected_by", "source", "tool", "tool_sha256", "stored_on", "started_utc")
$CsCustodyColumns = @("utc", "action", "by", "from", "to", "purpose", "files", "result", "manifest_sha256")
$CsEventLogs = @("Security", "System", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Sysmon/Operational")
$CsExhibitSources = @{
    "volatile_network.txt" = "TCP connection table (NetTCPIP)"; "volatile_udp_endpoints.txt" = "UDP endpoint table (NetTCPIP)"
    "volatile_arp_cache.txt" = "neighbour (ARP/NDP) cache"; "volatile_dns_cache.txt" = "DNS client cache"
    "volatile_routes.txt" = "routing tables"; "volatile_interfaces.txt" = "network adapters and IP addresses"
    "volatile_capture_approval.txt" = "the operator's statement at collection time (-ApprovedBy, -ApprovalRef)"
    "volatile_capture.etl" = "network adapters (pktmon, NIC level)"; "volatile_capture.pcapng" = "volatile_capture.etl, converted by pktmon"
    "volatile_sessions.txt" = "logon sessions (quser)"; "volatile_processes.csv" = "process table (Win32_Process)"
    "volatile_services.csv" = "service table (Win32_Service)"; "volatile_drivers.csv" = "loaded kernel drivers (Win32_SystemDriver)"
    "volatile_network_counters.txt" = "kernel protocol statistics (netstat -s)"; "volatile_firewall.txt" = "Windows Defender Firewall profiles"
    "volatile_defender.txt" = "Microsoft Defender status"; "volatile_eventlogs.txt" = "event log metadata (Get-WinEvent -ListLog)"
    "volatile_tool_check.txt" = "the programs used, their Authenticode signatures, AppInit_DLLs and IFEO"
}

function Get-CsSystemTool([string]$Name) {
    # Full path of a program in System32, or "" (the tests replace this off Windows).
    if (-not $env:SystemRoot) { return "" }
    $p = Join-Path (Join-Path $env:SystemRoot "System32") $Name
    if (Test-Path -LiteralPath $p) { return $p }
    return ""
}

function Invoke-CsNative([string]$Path, [string[]]$Arguments) {
    # Text output of a native program; a failure is "[Unavailable: ...]" (the tests replace this off Windows).
    if (-not $Path) { return "[Unavailable: program not found]" }
    try {
        $global:LASTEXITCODE = 0
        $out = & $Path @Arguments 2>&1 | Out-String -Width 400
        if ($LASTEXITCODE -ne 0) { return "[Unavailable: exit code $LASTEXITCODE] $out" }
        return $out
    } catch { return "[Unavailable: $($_.Exception.Message)]" }
}

function Get-CsRegValue([string]$Key, [string]$Name) {
    try { return (Get-ItemProperty -LiteralPath "Registry::$Key" -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

function Format-CsText($Objects) { return ($Objects | Format-Table -AutoSize | Out-String -Width 400) }
function Format-CsCsv($Objects) {
    # Windows PowerShell 5.1 needs -NoTypeInformation; PowerShell 7 has it as the default and warns that it is obsolete.
    if ($PSVersionTable.PSVersion.Major -ge 6) { $csv = $Objects | ConvertTo-Csv } else { $csv = $Objects | ConvertTo-Csv -NoTypeInformation }
    return (($csv) -join "`r`n") + "`r`n"
}

function Get-CsVolatileSteps {
    # Step, title, and per exhibit: file, the command shown in the report, the tool (cmdlet:Name or exe:file.exe),
    # whether it needs an elevated session, whether it is core (kept even when it fails), and how to run it.
    return @(
        @{ Step = 1; Title = "Active TCP/UDP sessions: they disappear when the connection closes"; Items = @(
            @{ File = "volatile_network.txt"; Show = "Get-NetTCPConnection"; Tool = "cmdlet:Get-NetTCPConnection"; Admin = $false; Core = $true
               Run = { Format-CsText (Get-NetTCPConnection -ErrorAction Stop | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, CreationTime) } },
            @{ File = "volatile_udp_endpoints.txt"; Show = "Get-NetUDPEndpoint"; Tool = "cmdlet:Get-NetUDPEndpoint"; Admin = $false; Core = $true
               Run = { Format-CsText (Get-NetUDPEndpoint -ErrorAction Stop | Select-Object LocalAddress, LocalPort, OwningProcess, CreationTime) } }) },
        @{ Step = 2; Title = "ARP and DNS caches, routing tables and interfaces: they change constantly"; Items = @(
            @{ File = "volatile_arp_cache.txt"; Show = "Get-NetNeighbor"; Tool = "cmdlet:Get-NetNeighbor"; Admin = $false; Core = $true
               Run = { Format-CsText (Get-NetNeighbor -ErrorAction Stop | Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State) } },
            @{ File = "volatile_dns_cache.txt"; Show = "Get-DnsClientCache"; Tool = "cmdlet:Get-DnsClientCache"; Admin = $false; Core = $false
               Run = { Format-CsText (Get-DnsClientCache -ErrorAction Stop | Select-Object Entry, RecordName, Type, Data, TimeToLive) } },
            @{ File = "volatile_routes.txt"; Show = "Get-NetRoute"; Tool = "cmdlet:Get-NetRoute"; Admin = $false; Core = $true
               Run = { Format-CsText (Get-NetRoute -ErrorAction Stop | Select-Object DestinationPrefix, NextHop, InterfaceAlias, RouteMetric) } },
            @{ File = "volatile_interfaces.txt"; Show = "Get-NetAdapter; Get-NetIPAddress"; Tool = "cmdlet:Get-NetAdapter"; Admin = $false; Core = $true
               Run = { (Format-CsText (Get-NetAdapter -ErrorAction Stop | Select-Object Name, InterfaceDescription, Status, MacAddress, PromiscuousMode, LinkSpeed)) +
                       (Format-CsText (Get-NetIPAddress -ErrorAction Stop | Select-Object InterfaceAlias, IPAddress, PrefixLength, AddressFamily)) } }) },
        @{ Step = 3; Title = "Live packet capture: traffic in progress (only when asked, with -Pcap SECONDS)"; Items = @() },
        @{ Step = 4; Title = "Logon sessions, processes, services and drivers: the memory tier of RFC 3227"; Items = @(
            @{ File = "volatile_sessions.txt"; Show = "quser"; Tool = "exe:quser.exe"; Admin = $false; Core = $true
               Run = { Invoke-CsNative (Get-CsSystemTool "quser.exe") @() } },
            @{ File = "volatile_processes.csv"; Show = "Get-CimInstance Win32_Process"; Tool = "cmdlet:Get-CimInstance"; Admin = $false; Core = $true
               Run = { Format-CsCsv (Get-CimInstance Win32_Process -ErrorAction Stop | Select-Object ProcessId, ParentProcessId, Name, CreationDate, ExecutablePath, CommandLine) } },
            @{ File = "volatile_services.csv"; Show = "Get-CimInstance Win32_Service"; Tool = "cmdlet:Get-CimInstance"; Admin = $false; Core = $false
               Run = { Format-CsCsv (Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name, State, StartMode, ProcessId, PathName, StartName) } },
            @{ File = "volatile_drivers.csv"; Show = "Get-CimInstance Win32_SystemDriver"; Tool = "cmdlet:Get-CimInstance"; Admin = $false; Core = $false
               Run = { Format-CsCsv (Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Where-Object { $_.State -eq "Running" } | Select-Object Name, PathName, State, StartMode) } }) },
        @{ Step = 5; Title = "Kernel counters and security state held in memory"; Items = @(
            @{ File = "volatile_network_counters.txt"; Show = "netstat -s"; Tool = "exe:netstat.exe"; Admin = $false; Core = $false
               Run = { Invoke-CsNative (Get-CsSystemTool "netstat.exe") @("-s") } },
            @{ File = "volatile_firewall.txt"; Show = "Get-NetFirewallProfile"; Tool = "cmdlet:Get-NetFirewallProfile"; Admin = $false; Core = $false
               Run = { Format-CsText (Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogBlocked, LogFileName) } },
            @{ File = "volatile_defender.txt"; Show = "Get-MpComputerStatus"; Tool = "cmdlet:Get-MpComputerStatus"; Admin = $false; Core = $false
               Run = { (Get-MpComputerStatus -ErrorAction Stop | Select-Object AMRunningMode, RealTimeProtectionEnabled, AntivirusSignatureVersion, AntivirusSignatureLastUpdated, IsTamperProtected | Format-List | Out-String -Width 400) } }) },
        @{ Step = 6; Title = "NetFlow and session metadata: kept by the router, switch or flow collector, not by this host"; Items = @() },
        @{ Step = 7; Title = "Event logs on disk (Security, System, PowerShell, Sysmon): exported and hashed, collected last"; Items = @() }
    )
}

$CsNetflowNote = "Step 6 (NetFlow and session metadata) is not on this host: flow records are kept by the router, switch, firewall or flow collector, for as long as that device is set to keep them (check its retention; do not assume). Ask its owner for an export of the incident window now, before it rotates."

function Get-CsModuleFile([string]$Name) {
    # The installed module's own file (its signed manifest), wherever the running session loaded it from.
    $m = $null
    try { $m = Get-Module -ListAvailable -Name $Name -SkipEditionCheck -ErrorAction Stop | Select-Object -First 1 }
    catch { $m = Get-Module -ListAvailable -Name $Name -ErrorAction SilentlyContinue | Select-Object -First 1 }   # 5.1: no -SkipEditionCheck
    if ($m -and $m.Path -and (Test-Path -LiteralPath $m.Path)) { return $m.Path }
    return ""
}

function Resolve-CsModulePath([string]$Path) {
    # PowerShell 7 loads Windows-only modules (Defender, ...) through a generated, unsigned proxy in %TEMP%
    # (remoteIpMoProxy_<Module>_<version>_localhost_<guid>.psm1). The program that runs is the real module: check that one.
    if ($Path -match 'remoteIpMoProxy_(.+?)_\d') { $real = Get-CsModuleFile $Matches[1]; if ($real) { return $real } }
    if ($Path -and (Test-Path -LiteralPath $Path)) { return $Path }
    return ""
}

function Get-CsToolFile([string]$Tool) {
    # The file behind a tool: a System32 program, or the module file of a cmdlet.
    if ($Tool -like "exe:*") { return Get-CsSystemTool $Tool.Substring(4) }
    if ($Tool -like "cmdlet:*") {
        $c = Get-Command $Tool.Substring(7) -ErrorAction SilentlyContinue
        if ($c -and $c.Module -and $c.Module.Path) { $r = Resolve-CsModulePath $c.Module.Path; if ($r) { return $r } }
        if ($c -and $c.DLL -and (Test-Path -LiteralPath $c.DLL)) { return $c.DLL }
    }
    return ""
}

function Get-CsToolName([string]$Tool) {
    if ($Tool -like "exe:*" -or $Tool -like "cmdlet:*") { return $Tool.Substring($Tool.IndexOf(":") + 1) }
    if ($Tool) { return $Tool }
    return "CyberShield DFIR $script:CsVersion (built in)"
}

function Get-CsStorageLabel([string]$Path) {
    # Where evidence is kept, in words a custody record can be checked against later: folder, volume, disk and serial.
    $full = (Resolve-Path -LiteralPath $Path).ProviderPath
    $parts = @($full)
    try {
        $letter = ([System.IO.Path]::GetPathRoot($full)).Substring(0, 1)
        $vol = Get-Volume -DriveLetter $letter -ErrorAction Stop
        $label = if ($vol.FileSystemLabel) { ", label $($vol.FileSystemLabel)" } else { "" }
        $parts += "volume $($vol.UniqueId) ($($vol.FileSystem)$label)"
        $disk = Get-Partition -DriveLetter $letter -ErrorAction Stop | Get-Disk -ErrorAction Stop
        $parts += "disk $($disk.Number): $($disk.FriendlyName), serial $(([string]$disk.SerialNumber).Trim())"
    } catch { }
    return ($parts -join "; ")
}

function New-CsAcquisition([string]$Master, [string]$Collector) {
    return @{ Master = $Master; Collector = $Collector; Rows = (New-Object System.Collections.ArrayList); Stored = $null
              Tools = @{}; Notes = (New-Object System.Collections.ArrayList); Steps = (New-Object System.Collections.ArrayList); Approval = $null }
}

function Add-CsExhibit($Acq, [string]$File, [string]$Show, [string]$Tool = "", [string]$Started = "") {
    # Records an exhibit already written to the master folder: hashed now, read-only now, one row in ACQUISITION.log.
    $path = Join-Path $Acq.Master $File
    if (-not $Acq.Stored) { $Acq.Stored = Get-CsStorageLabel $Acq.Master }
    $toolSha = ""
    if ($Tool) {
        if (-not $Acq.Tools.ContainsKey($Tool)) {
            $f = Get-CsToolFile $Tool
            $Acq.Tools[$Tool] = @{ Path = $f; Sha = $(if ($f) { (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLower() } else { "" }) }
        }
        $toolSha = $Acq.Tools[$Tool].Sha
    }
    $src = if ($script:CsExhibitSources.ContainsKey($File)) { $script:CsExhibitSources[$File] } elseif ($File -like "eventlog_*") { "event log, exported with wevtutil epl" } else { "see the command" }
    $row = [ordered]@{
        exhibit = "EX-{0:D2}" -f ($Acq.Rows.Count + 1); utc = Get-UtcStamp "yyyy-MM-ddTHH:mm:ss.fffZ"; file = $File
        bytes = (Get-Item -LiteralPath $path).Length; sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower()
        command = $Show; collected_by = $Acq.Collector; source = "$($env:COMPUTERNAME): $src"; tool = (Get-CsToolName $Tool)
        tool_sha256 = $toolSha; stored_on = $Acq.Stored; started_utc = $Started
    }
    (Get-Item -LiteralPath $path).IsReadOnly = $true          # read-only from the moment its digest exists
    $log = Join-Path $Acq.Master "ACQUISITION.log"
    if (-not (Test-Path -LiteralPath $log)) {
        [System.IO.File]::AppendAllText($log, "# CyberShield DFIR acquisition log | $($script:CsAcqColumns -join "`t")`n", $script:CsUtf8)
    }
    $line = ($script:CsAcqColumns | ForEach-Object { ([string]$row[$_]) -replace "[`t`r`n]", " " }) -join "`t"
    [System.IO.File]::AppendAllText($log, "$line`n", $script:CsUtf8)
    [System.IO.File]::AppendAllText((Join-Path $Acq.Master "ACQUISITION.sha256"), "$($row.sha256)  $File`n", $script:CsUtf8)
    [void]$Acq.Rows.Add($row)
    return $row
}

function Get-CsApprovalProblem([string]$By, [string]$Ref) {
    # "" when a capture's approval is complete, else why not (NIST SP 800-86 6.3.1: approval before recording traffic).
    $By = ($By -replace "\s+", " ").Trim(); $Ref = ($Ref -replace "\s+", " ").Trim()
    if ($By.Length -lt 3) { return "Recording traffic needs approval first (NIST SP 800-86 6.3.1): add -ApprovedBy `"who approved`" and -ApprovalRef `"ticket, e-mail or note`" (on your own machine: -ApprovedBy `"owner`" -ApprovalRef `"own lab`")." }
    if (-not $Ref) { return "Add -ApprovalRef: where the approval can be checked (ticket, e-mail, written note, `"own lab`")." }
    if ($By.Length -gt 120 -or $Ref.Length -gt 120) { return "-ApprovedBy and -ApprovalRef take at most 120 characters each." }
    return ""
}

function Get-CsApprovalText([string]$By, [string]$Ref, [string]$RecordedBy, [int]$Seconds) {
    return "# Approval to record network traffic (NIST SP 800-86 6.3.1), stated at collection time`r`n" +
           "approved_by`t$(($By -replace '\s+', ' ').Trim())`r`napproval_ref`t$(($Ref -replace '\s+', ' ').Trim())`r`n" +
           "recorded_by`t$RecordedBy`r`nrecorded_utc`t$(Get-UtcStamp 'yyyy-MM-ddTHH:mm:ss.fffZ')`r`n" +
           "scope`tnetwork adapters (pktmon, NIC level), headers only ($script:CsPcapSnapLen bytes per packet), $Seconds s at most`r`n" +
           "note`tCyberShield records what the operator stated; it does not verify the approval itself.`r`n"
}

function Start-CsCapture([string]$Master, [int]$Seconds) {
    # pktmon (Windows 10 2004 and later) on the network adapters only, headers only. Returns a capture or a note.
    $pk = Get-CsSystemTool "pktmon.exe"
    if (-not $pk) { return @{ Ok = $false; Note = "Step 3: packet capture asked but pktmon is not available (Windows 10 version 2004 or later): not started." } }
    $etl = Join-Path $Master "volatile_capture.etl"
    $cmdArgs = @("start", "--capture", "--comp", "nics", "--pkt-size", "$script:CsPcapSnapLen", "--file-name", $etl)
    $out = Invoke-CsNative $pk $cmdArgs
    if (([string]$out).StartsWith("[Unavailable")) { return @{ Ok = $false; Note = "Step 3: pktmon could not start ($(($out.Trim() -split "`n")[0]))." } }
    return @{ Ok = $true; Tool = $pk; Etl = $etl; Seconds = $Seconds; T0 = (Get-Date); Started = (Get-UtcStamp "yyyy-MM-ddTHH:mm:ss.fffZ")
              Show = "pktmon $($cmdArgs -join ' ')" }
}

function Stop-CsCapture($Acq, $Cap) {
    $left = $Cap.Seconds - ((Get-Date) - $Cap.T0).TotalSeconds
    if ($left -gt 0) { Start-Sleep -Milliseconds ([int]($left * 1000)) }
    $stop = Invoke-CsNative $Cap.Tool @("stop")
    if (-not (Test-Path -LiteralPath $Cap.Etl)) { [void]$Acq.Notes.Add("Step 3: pktmon wrote no file ($(($stop.Trim() -split "`n")[0]))."); return }
    [void](Add-CsExhibit $Acq "volatile_capture.etl" $Cap.Show "exe:pktmon.exe" $Cap.Started)
    $pcap = Join-Path $Acq.Master "volatile_capture.pcapng"
    $conv = Invoke-CsNative $Cap.Tool @("etl2pcap", $Cap.Etl, "--out", $pcap)
    if (Test-Path -LiteralPath $pcap) { [void](Add-CsExhibit $Acq "volatile_capture.pcapng" "pktmon etl2pcap volatile_capture.etl --out volatile_capture.pcapng" "exe:pktmon.exe") }
    else { [void]$Acq.Notes.Add("Step 3: the capture was kept as ETL only; conversion to pcapng failed ($(($conv.Trim() -split "`n")[0])).") }
}

function Get-CsToolCheck($Acq) {
    # Each program checked by its Authenticode signature (a signature cannot be forged from the examined machine, unlike
    # a list of digests kept on it), plus the Windows ways to force code into every program: AppInit_DLLs (T1546.010)
    # and an Image File Execution Options debugger on a tool (T1546.012). Returns @{ Text; Warnings }.
    $rows = @(); $warns = @()
    foreach ($t in ($Acq.Tools.Keys | Sort-Object)) {
        $f = $Acq.Tools[$t].Path
        if (-not $f) { $rows += "$(Get-CsToolName $t)`t(not found)"; continue }
        $status = "unknown"; $signer = ""
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $f -ErrorAction Stop
            $status = [string]$sig.Status
            if ($sig.SignerCertificate) { $signer = [string]$sig.SignerCertificate.Subject }
        } catch { $status = "not checked ($($_.Exception.Message))" }
        if ($status -eq "Valid" -and $signer -match "O=Microsoft Corporation") { $verdict = "OK: valid signature, Microsoft Corporation" }
        elseif ($status -eq "Valid") { $verdict = "signed, but not by Microsoft: $signer"; $warns += "$(Get-CsToolName $t) ($f) is signed by $signer, not Microsoft." }
        else { $verdict = "NOT VALID: $status"; $warns += "$(Get-CsToolName $t) ($f): signature $status. Its output may be false." }
        $rows += "$(Get-CsToolName $t)`t$f`tSHA-256 $($Acq.Tools[$t].Sha)`t$verdict"
    }
    $pre = @()
    foreach ($k in "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows") {
        $dlls = [string](Get-CsRegValue $k "AppInit_DLLs"); $load = Get-CsRegValue $k "LoadAppInit_DLLs"
        if ($dlls.Trim() -and [int]("0" + $load) -eq 1) { $pre += "WARNING: AppInit_DLLs forces '$($dlls.Trim())' into every program that loads user32 ($k): the tools may be hiding things. Treat this collection as untrusted and image the memory." }
    }
    foreach ($t in $Acq.Tools.Keys) {
        if ($t -notlike "exe:*") { continue }
        $exe = $t.Substring(4)
        $dbg = Get-CsRegValue "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$exe" "Debugger"
        if ($dbg) { $pre += "WARNING: Image File Execution Options runs '$dbg' instead of $exe." }
    }
    $warns += $pre
    $text = "# Programs used by this collection, fingerprinted before it started, checked by their Authenticode signature`r`n" +
            ($rows -join "`r`n") + "`r`n`r`n" +
            $(if ($pre) { $pre -join "`r`n" } else { "No code is forced into every program (AppInit_DLLs off, no Image File Execution Options debugger on the tools)." }) +
            "`r`n`r`nLimits: the signature is checked by this Windows itself, so a kernel-level rootkit could still lie; DLLs loaded by the programs are not checked one by one. A valid signature lowers the risk of a replaced program; it does not prove the system is clean. RFC 3227 Sections 2.2 and 5 ask for trusted programs on read-only media.`r`n"
    return @{ Text = $text; Warnings = $warns }
}

function Save-CsVolatile([string]$Master, $Acq = $null, [int]$PcapSeconds = 0, $Approval = $null) {
    # Collects the volatile state in the order of Get-CsVolatileSteps and returns the acquisition (rows, notes, steps).
    $ErrorActionPreference = "Continue"   # partial output is better than none during live response
    if (-not $Acq) { $Acq = New-CsAcquisition $Master "$env:USERNAME@$env:COMPUTERNAME" }
    $admin = Test-CsAdmin
    $steps = Get-CsVolatileSteps
    foreach ($s in $steps) {                 # fingerprint every program first: milliseconds, never delays step 1
        foreach ($it in $s.Items) {
            if (-not $Acq.Tools.ContainsKey($it.Tool)) {
                $f = Get-CsToolFile $it.Tool
                $Acq.Tools[$it.Tool] = @{ Path = $f; Sha = $(if ($f) { (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLower() } else { "" }) }
            }
        }
    }
    $cap = $null
    foreach ($s in $steps) {
        $done = @()
        foreach ($it in $s.Items) {
            if ($it.Admin -and -not $admin) { [void]$Acq.Notes.Add("Step $($s.Step): $($it.File) skipped, it needs an elevated session."); continue }
            try { $content = [string](& $it.Run) } catch { $content = "[Unavailable: $($_.Exception.Message)]" }
            if (([string]$content).StartsWith("[Unavailable") -or -not $content.Trim()) {
                $why = if ($content.Trim()) { ($content.Trim() -split "`n")[0] } else { "no output" }
                [void]$Acq.Notes.Add("Step $($s.Step): $($it.File) $(if ($it.Core) { 'recorded as unavailable' } else { 'not collected' }) ($why).")
                if (-not $it.Core) { continue }
                if (-not $content.Trim()) { $content = "[Unavailable: no output]`r`n" }
            }
            [System.IO.File]::WriteAllText((Join-Path $Master $it.File), $content, $script:CsUtf8)
            [void](Add-CsExhibit $Acq $it.File $it.Show $it.Tool)
            $done += $it.File
        }
        if ($s.Step -eq 3) {
            $apBy = if ($Approval) { [string]$Approval.By } else { "" }; $apRef = if ($Approval) { [string]$Approval.Ref } else { "" }
            $apProblem = Get-CsApprovalProblem $apBy $apRef
            if ($PcapSeconds -le 0) { [void]$Acq.Notes.Add("Step 3: no packet capture (not asked). Recording traffic needs approval first (NIST SP 800-86 6.3.1): add -Pcap SECONDS -ApprovedBy WHO -ApprovalRef REF when you have it.") }
            elseif (-not $admin) { [void]$Acq.Notes.Add("Step 3: packet capture needs an elevated session.") }
            elseif ($apProblem) { [void]$Acq.Notes.Add("Step 3: no packet capture: $apProblem") }
            else {
                $secs = [Math]::Min($PcapSeconds, $script:CsPcapMaxSeconds)
                [System.IO.File]::WriteAllText((Join-Path $Master "volatile_capture_approval.txt"), (Get-CsApprovalText $apBy $apRef $Acq.Collector $secs), $script:CsUtf8)
                [void](Add-CsExhibit $Acq "volatile_capture_approval.txt" "-ApprovedBy -ApprovalRef (operator's statement)")
                $done += "volatile_capture_approval.txt"
                $Acq.Approval = @{ By = ($apBy -replace "\s+", " ").Trim(); Ref = ($apRef -replace "\s+", " ").Trim(); Seconds = $secs }
                $cap = Start-CsCapture $Master $secs
                if ($cap.Ok) { $done += "volatile_capture.etl (running $($cap.Seconds) s)" } else { [void]$Acq.Notes.Add($cap.Note); $cap = $null }
            }
        }
        if ($s.Step -eq 5) {
            [void]$Acq.Notes.Add("Step 5: open files are not listed: Windows has no built-in equivalent of lsof (Sysinternals handle.exe, by hand).")
        }
        if ($s.Step -eq 6) { $done += "not on this host (see the note on NetFlow)" }
        if ($s.Step -eq 7) {
            $meta = @()
            foreach ($ln in $script:CsEventLogs) {
                try {
                    $l = Get-WinEvent -ListLog $ln -ErrorAction Stop
                    $meta += [pscustomobject]@{ Log = $ln; Records = $l.RecordCount; Bytes = $l.FileSize; MaxBytes = $l.MaximumSizeInBytes; Mode = $l.LogMode; LastWrite = $l.LastWriteTime }
                } catch {
                    $why = if ($ln -like "*Sysmon*") { " (Sysmon is not installed)" } else { "" }
                    [void]$Acq.Notes.Add("Step 7: $ln is not present on this computer$why`: nothing to export."); continue
                }
                $name = "eventlog_" + ($ln -replace '[^A-Za-z0-9]+', '_') + ".evtx"
                $dst = Join-Path $Master $name
                $out = Invoke-CsNative (Get-CsSystemTool "wevtutil.exe") @("epl", $ln, $dst)
                if (Test-Path -LiteralPath $dst) {
                    if (-not $Acq.Tools.ContainsKey("exe:wevtutil.exe")) { $wf = Get-CsSystemTool "wevtutil.exe"; $Acq.Tools["exe:wevtutil.exe"] = @{ Path = $wf; Sha = $(if ($wf) { (Get-FileHash -LiteralPath $wf -Algorithm SHA256).Hash.ToLower() } else { "" }) } }
                    [void](Add-CsExhibit $Acq $name "wevtutil epl `"$ln`" $name" "exe:wevtutil.exe"); $done += $name
                } else { [void]$Acq.Notes.Add("Step 7: $ln not exported ($(($out.Trim() -split "`n")[0]))$(if (-not $admin) { '; the Security log needs an elevated session' }).") }
            }
            if ($meta) {
                [System.IO.File]::WriteAllText((Join-Path $Master "volatile_eventlogs.txt"), (Format-CsText $meta), $script:CsUtf8)
                [void](Add-CsExhibit $Acq "volatile_eventlogs.txt" "Get-WinEvent -ListLog" "cmdlet:Get-WinEvent"); $done += "volatile_eventlogs.txt"
            }
        }
        [void]$Acq.Steps.Add(@{ Step = $s.Step; Title = $s.Title; Done = $done })
    }
    if ($cap) { Stop-CsCapture $Acq $cap }
    $check = Get-CsToolCheck $Acq
    [System.IO.File]::WriteAllText((Join-Path $Master "volatile_tool_check.txt"), $check.Text, $script:CsUtf8)
    [void](Add-CsExhibit $Acq "volatile_tool_check.txt" "Get-FileHash; Get-AuthenticodeSignature (each program)" "cmdlet:Get-AuthenticodeSignature")
    foreach ($w in $check.Warnings) { [void]$Acq.Notes.Add($w) }
    if ($admin) {                             # immutable for everyone, as chattr +i on Linux; undo: icacls FILE /remove:d *S-1-1-0
        # Deny only the rights that change or delete (delete, write data, append, write extended attributes, write
        # attributes). Not the generic (W): it includes SYNCHRONIZE, which Windows also asks for to open a file just to read.
        $ic = Get-CsSystemTool "icacls.exe"; $bad = 0
        foreach ($r in $Acq.Rows) { if (([string](Invoke-CsNative $ic @((Join-Path $Master $r.file), "/deny", $script:CsDenyChange))).StartsWith("[Unavailable")) { $bad++ } }
        if ($bad) { [void]$Acq.Notes.Add("$bad exhibit(s) are read-only but could not be protected against deletion (icacls).") }
    }
    return $Acq
}

# ------------------------------------------------------------------ chain of custody after acquisition

function Get-CsCasePaths([string]$Case) {
    $root = (Resolve-Path -LiteralPath $Case).ProviderPath.TrimEnd('\', '/')
    if ((Split-Path -Leaf $root) -eq "01_IMMUTABLE_MASTER") { $root = Split-Path -Parent $root }
    return @{ Root = $root; Master = (Join-Path $root "01_IMMUTABLE_MASTER"); Id = (Split-Path -Leaf $root) }
}

function Test-CsMaster([string]$Master) {
    # The exhibits of a case checked against ACQUISITION.sha256: @{ Ok; Changed; Missing }.
    $res = @{ Ok = @(); Changed = @(); Missing = @() }
    foreach ($line in [System.IO.File]::ReadAllLines((Join-Path $Master "ACQUISITION.sha256"))) {
        $parts = $line -split "  ", 2
        if ($parts.Count -lt 2) { continue }
        $p = Join-Path $Master $parts[1]
        if (-not (Test-Path -LiteralPath $p)) { $res.Missing += $parts[1] }
        elseif ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower() -ne $parts[0]) { $res.Changed += $parts[1] }
        else { $res.Ok += $parts[1] }
    }
    return $res
}

function Add-CsCustodyRow([string]$Root, $Row) {
    $p = Join-Path $Root "CUSTODY.log"
    if (-not (Test-Path -LiteralPath $p)) { [System.IO.File]::AppendAllText($p, "# CyberShield DFIR custody log | $($script:CsCustodyColumns -join "`t")`n", $script:CsUtf8) }
    $line = ($script:CsCustodyColumns | ForEach-Object { (([string]$Row[$_]) -replace "\s+", " ").Trim() }) -join "`t"
    [System.IO.File]::AppendAllText($p, "$line`n", $script:CsUtf8)
}

function Invoke-CsCustodyTransfer([string]$Case, [string]$To, [string]$Purpose) {
    # Copies a case to -To, only if it still matches its acquisition digests; checks every file on arrival; records the
    # movement in CUSTODY.log (in the case and in the copy) and in the vault. Returns @{ Ok; Lines }.
    if (-not (Test-Path -LiteralPath (Join-Path (Join-Path $Case "01_IMMUTABLE_MASTER") "ACQUISITION.sha256")) -and
        -not (Test-Path -LiteralPath (Join-Path $Case "ACQUISITION.sha256"))) {
        return @{ Ok = $false; Lines = @("[ERROR] $Case is not a CyberShield case (no 01_IMMUTABLE_MASTER\ACQUISITION.sha256).") }
    }
    $c = Get-CsCasePaths $Case
    $Purpose = ($Purpose -replace "\s+", " ").Trim()
    if ($Purpose.Length -lt 5) { return @{ Ok = $false; Lines = @("[ERROR] Say why the evidence moves: -Purpose `"...`" (the custody record must state the purpose).") } }
    if (-not (Test-Path -LiteralPath $To -PathType Container)) { return @{ Ok = $false; Lines = @("[ERROR] $To not found: is the disk connected?") } }
    $dest = (Resolve-Path -LiteralPath $To).ProviderPath.TrimEnd('\', '/')
    if ($dest -eq $c.Root -or $dest.StartsWith($c.Root + [System.IO.Path]::DirectorySeparatorChar)) { return @{ Ok = $false; Lines = @("[ERROR] The destination is inside the case itself.") } }
    $target = Join-Path $dest $c.Id
    if (Test-Path -LiteralPath $target) { return @{ Ok = $false; Lines = @("[ERROR] $target already exists: a copy is never overwritten. Use another folder.") } }
    $who = "$env:USERNAME@$env:COMPUTERNAME"
    $chk = Test-CsMaster $c.Master
    if ($chk.Changed.Count -or $chk.Missing.Count) {
        try { Write-TamperEvidentLog 0 "SEALED" "-" "Custody check failed: $($c.Id) CHANGED:$($chk.Changed.Count) MISSING:$($chk.Missing.Count) BY:$who" $null $false | Out-Null } catch { }
        return @{ Ok = $false; Lines = @("[ERROR] The master no longer matches its acquisition digests ($($chk.Changed.Count) changed, $($chk.Missing.Count) missing: $((@($chk.Changed) + @($chk.Missing) | Select-Object -First 5) -join ', ')). Nothing was copied, and the failed check is in the vault. Treat this as an integrity incident.") }
    }
    $files = @(Get-ChildItem -LiteralPath $c.Root -Recurse -File | ForEach-Object { $_.FullName.Substring($c.Root.Length + 1) } | Sort-Object)
    $before = @{}; foreach ($rel in $files) { $before[$rel] = (Get-FileHash -LiteralPath (Join-Path $c.Root $rel) -Algorithm SHA256).Hash.ToLower() }
    Copy-Item -LiteralPath $c.Root -Destination $target -Recurse
    $bad = @(); $manifest = @()
    foreach ($rel in $files) {
        $p = Join-Path $target $rel
        $h = if (Test-Path -LiteralPath $p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower() } else { "" }
        if ($h -ne $before[$rel]) { $bad += $rel }
        $manifest += "$h  $($rel -replace '\\', '/')"
    }
    $manPath = Join-Path $target ("TRANSFER-" + (Get-UtcStamp "yyyyMMddTHHmmssZ") + ".sha256")
    [System.IO.File]::WriteAllText($manPath, (($manifest -join "`n") + "`n"), $script:CsUtf8)
    $msha = (Get-FileHash -LiteralPath $manPath -Algorithm SHA256).Hash.ToLower()
    Get-ChildItem -LiteralPath (Join-Path $target "01_IMMUTABLE_MASTER") -File | ForEach-Object { $_.IsReadOnly = $true }
    (Get-Item -LiteralPath $manPath).IsReadOnly = $true
    $result = if ($bad.Count) { "MISMATCH $($bad.Count) of $($files.Count)" } else { "OK $($files.Count)/$($files.Count) verified" }
    $row = @{ utc = (Get-UtcStamp "yyyy-MM-ddTHH:mm:ss.fffZ"); action = "transfer (copy)"; by = $who; from = (Get-CsStorageLabel $c.Root)
              to = (Get-CsStorageLabel $target); purpose = $Purpose; files = $files.Count; result = $result; manifest_sha256 = $msha }
    Add-CsCustodyRow $c.Root $row
    Add-CsCustodyRow $target $row
    try { Write-TamperEvidentLog 0 "SEALED" "-" "Custody transfer: $($c.Id) FILES:$($files.Count) RESULT:$(if ($bad.Count) { 'MISMATCH' } else { 'OK' }) TO:$($target -replace ' ', '_') BY:$who MANIFEST_SHA256:$msha" $null $false | Out-Null }
    catch { Write-Warning "Transfer not recorded in the vault: $($_.Exception.Message)" }
    $head = if ($bad.Count) { "[MISMATCH] $($c.Id): $($files.Count) file(s) copied to $target, $($bad.Count) differ: $(($bad | Select-Object -First 5) -join ', ')." } else { "[OK] $($c.Id): $($files.Count) file(s) copied to $target, each one checked on arrival." }
    return @{ Ok = ($bad.Count -eq 0); Lines = @($head, "  from: $($row.from)", "  to:   $($row.to)", "  why:  $Purpose",
                                                 "  manifest of the copy: $manPath (SHA-256 $msha)", "Recorded in CUSTODY.log (in the case and in the copy) and in the vault.") }
}

function Get-CsCustodyText([string]$Case) {
    # The whole chain of custody of one case, checked now. Returns @{ Code; Text }.
    if (-not (Test-Path -LiteralPath $Case)) { return @{ Code = 2; Text = "[ERROR] $Case not found." } }
    $c = Get-CsCasePaths $Case
    if (-not (Test-Path -LiteralPath (Join-Path $c.Master "ACQUISITION.sha256"))) { return @{ Code = 2; Text = "[ERROR] $($c.Root) is not a CyberShield case (no 01_IMMUTABLE_MASTER\ACQUISITION.sha256)." } }
    $out = @("CHAIN OF CUSTODY: $($c.Id)", "Kept on: $(Get-CsStorageLabel $c.Root)", "", "ACQUISITION (what, when, from where, with which tool, by whom, SHA-256)")
    $logPath = Join-Path $c.Master "ACQUISITION.log"
    if (Test-Path -LiteralPath $logPath) {
        $lines = [System.IO.File]::ReadAllLines($logPath)
        $cols = ($lines[0] -split " \| ", 2)[-1] -split "`t"
        foreach ($l in ($lines | Select-Object -Skip 1)) {
            $v = $l -split "`t"; $r = @{}
            for ($i = 0; $i -lt [Math]::Min($cols.Count, $v.Count); $i++) { $r[$cols[$i]] = $v[$i] }
            $sha = [string]$r["sha256"]; $short = if ($sha.Length -ge 16) { $sha.Substring(0, 16) } else { $sha }
            $when = if ($r["started_utc"]) { "$($r['started_utc']) -> $($r['utc'])" } else { $r["utc"] }
            $out += "  $($r['exhibit'])  $when  $($r['file'])  SHA-256 $short...  by $($r['collected_by'])"
            if ($r["source"] -or $r["tool"]) { $out += "        from $($r['source']); tool $($r['tool'])" }
        }
    }
    $chk = Test-CsMaster $c.Master
    $n = $chk.Ok.Count + $chk.Changed.Count + $chk.Missing.Count
    $line = "INTEGRITY NOW: $($chk.Ok.Count) of $n exhibit(s) match their acquisition digests"
    if ($chk.Changed.Count) { $line += "; CHANGED: $($chk.Changed -join ', ')" }
    if ($chk.Missing.Count) { $line += "; MISSING: $($chk.Missing -join ', ')" }
    $out += @("", $line, "", "MOVEMENTS (CUSTODY.log)")
    $cl = Join-Path $c.Root "CUSTODY.log"
    $moves = @()
    if (Test-Path -LiteralPath $cl) { $moves = @([System.IO.File]::ReadAllLines($cl) | Select-Object -Skip 1) }
    foreach ($m in $moves) {
        $v = $m -split "`t"; $r = @{}
        for ($i = 0; $i -lt [Math]::Min($script:CsCustodyColumns.Count, $v.Count); $i++) { $r[$script:CsCustodyColumns[$i]] = $v[$i] }
        $out += @("  $($r['utc'])  $($r['action']) by $($r['by']): $($r['result'])", "        from $($r['from'])", "        to   $($r['to'])", "        why  $($r['purpose'])")
    }
    if (-not $moves) { $out += "  none since acquisition" }
    try {
        $seals = @([System.IO.File]::ReadAllLines((Get-CsPaths).Log) | Where-Object { $_ -like "*$($c.Id)*" } | ForEach-Object { (($_ -split "\] \[-\] ", 2)[-1] -split " \| PREV_HASH")[0] })
        $out += @("", "IN THE VAULT") + @($seals | Select-Object -Last 10 | ForEach-Object { "  $_" })
    } catch { $out += @("", "IN THE VAULT: not readable (run elevated)") }
    $code = if ($chk.Changed.Count -or $chk.Missing.Count) { 2 } else { 0 }
    return @{ Code = $code; Text = ($out -join "`n") }
}

function ConvertTo-CsEvidenceHtml($Acq) {
    # The report's sections for a collection: order of collection, exhibits with their custody fields, deviations.
    $steps = ($Acq.Steps | ForEach-Object { "<tr><td>$($_.Step)</td><td>$(ConvertTo-HtmlSafe $_.Title)</td><td>$(ConvertTo-HtmlSafe $(if ($_.Done) { $_.Done -join ', ' } else { 'nothing collected in this step (see Deviations from procedure)' }))</td></tr>" }) -join ""
    $ex = ($Acq.Rows | ForEach-Object {
        $when = if ($_.started_utc) { "$($_.started_utc)<br>to $($_.utc)" } else { $_.utc }
        $tool = "$(ConvertTo-HtmlSafe $_.tool)$(if ($_.tool_sha256) { '<br><small>SHA-256 ' + $_.tool_sha256 + '</small>' })"
        "<tr><td>$($_.exhibit)</td><td>$when</td><td><b>$(ConvertTo-HtmlSafe $_.file)</b><br><small>From: $(ConvertTo-HtmlSafe $_.source)</small></td><td>$($_.bytes)</td><td><code>$($_.sha256)</code></td><td><code>$(ConvertTo-HtmlSafe $_.command)</code><br>$tool</td></tr>"
    }) -join ""
    $ap = if ($Acq.Approval) { "<h3>Approval to record traffic (NIST SP 800-86 6.3.1)</h3><p>Approved by $(ConvertTo-HtmlSafe $Acq.Approval.By); reference: $(ConvertTo-HtmlSafe $Acq.Approval.Ref). Stated by the operator at collection time, written and hashed as an exhibit before the capture started, and sealed in the vault. CyberShield records the approval; it does not verify it.</p>" } else { "" }
    $dev = if ($Acq.Notes.Count) { "<ul>" + (($Acq.Notes | ForEach-Object { "<li>$(ConvertTo-HtmlSafe $_)</li>" }) -join "") + "</ul>" } else { "<p>None recorded.</p>" }
    return "<h3>Order of collection: most volatile first (ISO/IEC 27037:2012 6.8; RFC 3227 Section 2.1 applied to the network; NIST SP 800-86 5.2.1)</h3>" +
           "<table><tr><th>Step</th><th>What and why</th><th>Collected</th></tr>$steps</table>" +
           "<p>$(ConvertTo-HtmlSafe $script:CsNetflowNote)</p>" +
           "<h3>Exhibits and acquisition log (NIST SP 800-86 3.1.2; ISO/IEC 27037:2012 6.1)</h3>" +
           "<p>Each exhibit was hashed the moment it was written and made read-only. Recorded in ACQUISITION.log and ACQUISITION.sha256. Collected by $(ConvertTo-HtmlSafe $Acq.Collector). Kept on: $(ConvertTo-HtmlSafe $Acq.Stored).</p>" +
           "<table><tr><th>Exhibit</th><th>UTC</th><th>File and source</th><th>Bytes</th><th>SHA-256</th><th>Command and tool</th></tr>$ex</table>" +
           $ap + "<h3>Deviations from procedure</h3>$dev"
}

function Export-ForensicBrief([string]$Mode, [hashtable]$Alert, [string]$BaseDir = "", [int]$PcapSeconds = 0, $Approval = $null) {
    # Mode: incident | volatile | custody. Returns the HTML report path.
    $cfg = Get-CsConfig
    $tsId = Get-UtcStamp "yyyyMMdd-HHmmss-fffZ"; $utcNow = Get-UtcStamp "yyyy-MM-dd HH:mm:ss UTC"
    $base = if ($BaseDir) { $BaseDir } else { Get-CsEvidenceBase $cfg }
    $ruleId = ([string]$Alert.id) -replace '[^A-Za-z0-9-]', ''
    if (-not $ruleId) { $ruleId = "manual" }
    $caseId = "CASE-$ruleId-$tsId"
    $outDir = Join-Path $base "SOC-Reports"; $caseDir = Join-Path $base $caseId
    $master = Join-Path $caseDir "01_IMMUTABLE_MASTER"; $work = Join-Path $caseDir "02_WORKING_COPY"
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $iocs = Extract-IoCs $Alert.details
    $vault = (Test-CsVault).Message
    $rows = [ordered]@{
        "Case ID" = $caseId
        "Rule" = "$($Alert.id) — $($Alert.title)"
        "Severity score" = "$($Alert.cvss)/10 [$($Alert.severity)] (rule-assigned, CVSS scale; not a CVSS assessment)"
        "MITRE ATT&CK" = "$($Alert.tactic) | $($Alert.mitre)"
        "Weakness (CWE)" = $Alert.cwe
        "Compliance reference" = $Alert.compliance
        "Known false positives (rule)" = $(if ($Alert.falsepositives) { $Alert.falsepositives } else { "None listed" })
        "Source IPs / users" = "$(($iocs.IPs) -join ', ') / $(($iocs.Users) -join ', ')"
        "Host / analyst" = "$env:COMPUTERNAME | $env:USERNAME"
        "Audit vault" = $vault
    }
    $body = ""
    if ($Mode -eq "volatile" -or $Mode -eq "custody") {
        New-Item -ItemType Directory -Force -Path $master, $work | Out-Null
        $acqObj = Save-CsVolatile $master $null $PcapSeconds $Approval
        if ($acqObj.Approval) {
            try { Write-TamperEvidentLog 0 "SEALED" "-" "Capture approved: $(Split-Path -Leaf $caseDir) BY:$($acqObj.Approval.By -replace ' ', '_') REF:$($acqObj.Approval.Ref -replace ' ', '_') RECORDED_BY:$($acqObj.Collector) SECONDS:$($acqObj.Approval.Seconds)" $null $false | Out-Null }
            catch { Write-Warning "Approval not recorded in the vault: $($_.Exception.Message)" }
        }
        $rows["Exhibits"] = "$($acqObj.Rows.Count), hashed at acquisition and read-only (ACQUISITION.log, ACQUISITION.sha256)"
        $body += ConvertTo-CsEvidenceHtml $acqObj
        $body += "<p>Process memory was not dumped (WinPmem or ProcDump by hand, hashing their output at once). Chain of custody: Invoke the engine with -Custody `"$(ConvertTo-HtmlSafe $caseDir)`" to show and check it.</p>"
    }
    if ($Mode -eq "custody") {
        $manifest = @(); $verif = @()
        foreach ($f in Get-ChildItem -LiteralPath $master -File) {
            $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLower()
            $dst = Join-Path $work $f.Name
            Copy-Item -LiteralPath $f.FullName -Destination $dst -Force
            $ok = ((Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLower() -eq $h)
            $verif += "$($f.Name): $(if ($ok) { 'OK' } else { 'MISMATCH' }) (working copy re-hashed)"
            if (-not $f.IsReadOnly) { $f.IsReadOnly = $true }   # exhibits are already read-only (and protected, elevated)
            $manifest += "$h  $($f.Name)"
        }
        $manPath = Join-Path $master "CHAIN-OF-CUSTODY.sha256"
        [System.IO.File]::WriteAllText($manPath, (($manifest -join "`n") + "`n"), $script:CsUtf8)
        $manHash = (Get-FileHash -LiteralPath $manPath -Algorithm SHA256).Hash.ToLower()
        (Get-Item -LiteralPath $manPath).IsReadOnly = $true
        [System.IO.File]::WriteAllText((Join-Path $caseDir "CHAIN-OF-CUSTODY.txt"),
            "Case: $caseId`nSealed (UTC): $utcNow`nCustodian: $env:USERNAME @ $env:COMPUTERNAME`nManifest SHA-256: $manHash`n", $script:CsUtf8)
        $rows["Manifest SHA-256"] = $manHash
        $body += "<h3>Chain of custody (ISO/IEC 27037:2012 6.1; RFC 3227 Section 4.1)</h3><p>Master files hashed (SHA-256, sha256sum format), copied to the working folder, re-hashed and marked read-only (the read-only attribute can be removed by the owner; it is not immutability).</p><pre>$(ConvertTo-HtmlSafe (($manifest + '' + $verif) -join "`n"))</pre>"
        $body += "<table><tr><th>Released by</th><th>Received by</th><th>Date / time (UTC)</th></tr><tr><td>&nbsp;</td><td>&nbsp;</td><td>&nbsp;</td></tr></table>"
    }
    if ($Mode -eq "incident") {
        $tip = @($iocs.IPs | Where-Object { Test-SafePublicIP $_ }) | Select-Object -First 1
        $rec = if ($tip) { "cybershield_win.ps1 -Block $tip   (elevated)" } else { "Review the account (Get-LocalUser, net user) and reset the password if the activity was not authorised." }
        $body += "<h3>Analysis & containment (NIST SP 800-61r3)</h3><pre>STEP 1  qwinsta; Get-NetTCPConnection -State Established`nSTEP 2  Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} -MaxEvents 20`nSTEP 3  $(ConvertTo-HtmlSafe $rec)`n`nEvent: $(ConvertTo-HtmlSafe $Alert.details)</pre>"
    }
    $tr = ($rows.GetEnumerator() | ForEach-Object { "<tr><td><b>$(ConvertTo-HtmlSafe $_.Key)</b></td><td>$(ConvertTo-HtmlSafe $_.Value)</td></tr>" }) -join ""
    $title = @{ incident = "SECURITY INCIDENT REPORT"; volatile = "VOLATILE STATE ACQUISITION REPORT"; custody = "CHAIN OF CUSTODY RECORD" }[$Mode]
    $html = "<!DOCTYPE html><html><head><meta charset='utf-8'><title>$title</title><style>body{font-family:Segoe UI,Arial;font-size:12px;margin:24px}.hdr{background:#0f172a;color:#fff;padding:12px;display:flex;justify-content:space-between}table{width:100%;border-collapse:collapse;margin-top:8px}th{background:#0f172a;color:#fff;padding:5px;text-align:left}td{border:1px solid #cbd5e1;padding:5px;vertical-align:top}pre{background:#f1f5f9;border:1px solid #cbd5e1;padding:8px;white-space:pre-wrap}</style></head><body>" +
            "<div class='hdr'><div><b>CYBERSHIELD DFIR v$script:CsVersion — $title</b><br><small>Educational & lab edition | MIT License, no warranties</small></div><div style='color:#fbbf24'><b>$(ConvertTo-HtmlSafe $cfg.tlp)</b><br><small>$utcNow</small></div></div>" +
            "<h3>Case metadata</h3><table><tr><th>Parameter</th><th>Record</th></tr>$tr</table>$body" +
            "<h3>Report integrity</h3><pre>$(ConvertTo-HtmlSafe (Get-CsReportIntegritySteps "$($Mode.ToUpper())-$tsId.html"))</pre>" +
            "<h3>Sign-off</h3><table><tr><th>Lead analyst: $(ConvertTo-HtmlSafe $env:USERNAME)</th><th>Reviewer</th></tr><tr><td>Signature: _______________________</td><td>Name / date (UTC): ___________________</td></tr></table></body></html>"
    $htmlPath = Join-Path $outDir "$($Mode.ToUpper())-$tsId.html"
    [System.IO.File]::WriteAllText($htmlPath, $html, $script:CsUtf8)
    # Integrity: a sha256sum-format sidecar; as administrator the digest is also sealed in the HMAC-chained vault.
    $leaf = Split-Path -Leaf $htmlPath
    $digest = (Get-FileHash -LiteralPath $htmlPath -Algorithm SHA256).Hash.ToLower()
    [System.IO.File]::WriteAllText("$htmlPath.sha256", "$digest  $leaf`n", $script:CsUtf8)
    if (Test-CsAdmin) {
        try { Write-TamperEvidentLog 0 "SEALED" "-" "Report sealed: $leaf SHA256:$digest" $null $false | Out-Null }
        catch { Write-Warning "Report not sealed in the vault: $($_.Exception.Message)" }
    }
    return $htmlPath
}

# CVSS v3.1 qualitative bands with the colours most scanners and SIEMs use (critical red, high orange, medium yellow,
# low green). Keep in sync with SEVERITY_BANDS in linux/cybershield_linux.py (a test compares them).
$script:CsSeverityBands = @(
    @{ Min = 9.0; Label = "CRITICAL"; Background = "#b91c1c"; Foreground = "#ffffff" },
    @{ Min = 7.0; Label = "HIGH"; Background = "#c2410c"; Foreground = "#ffffff" },
    @{ Min = 4.0; Label = "MEDIUM"; Background = "#facc15"; Foreground = "#111827" },
    @{ Min = 0.1; Label = "LOW"; Background = "#15803d"; Foreground = "#ffffff" },
    @{ Min = 0.0; Label = "NONE"; Background = "#475569"; Foreground = "#ffffff" }
)

function Get-CsSeverityBand($Score) {
    $value = 0.0
    if (-not [double]::TryParse([string]$Score, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$value)) { $value = 0.0 }
    foreach ($b in $script:CsSeverityBands) { if ($value -ge $b.Min) { return $b } }
    return $script:CsSeverityBands[-1]
}

function Get-CsCoverage {
    # Rules from the installed sigma_rules.json; validation from the ATT&CK Navigator layer installed next to them.
    $rulesPath = (Get-CsPaths).Rules
    if (-not (Test-Path -LiteralPath $rulesPath)) { $rulesPath = Join-Path (Split-Path -Parent $PSScriptRoot) "rules\sigma_rules.json" }
    $rules = @([System.IO.File]::ReadAllText($rulesPath) | ConvertFrom-Json | ForEach-Object { $_ })   # unrolled for PowerShell 5.1
    $layerPath = Join-Path $script:CsVaultDir "attack_layer.json"
    if (-not (Test-Path -LiteralPath $layerPath)) { $layerPath = Join-Path (Split-Path -Parent $PSScriptRoot) "integrations\attack\cybershield_layer.json" }
    $valid = @{}
    if (Test-Path -LiteralPath $layerPath) {
        foreach ($t in ([System.IO.File]::ReadAllText($layerPath) | ConvertFrom-Json).techniques) {
            if ($t.comment) { $valid["$($t.techniqueID)|$($t.tactic)"] = ($t.comment -split ' \| ')[2] }
        }
    } else { $layerPath = $null }
    $order = @("reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
               "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection",
               "command-and-control", "exfiltration", "impact")
    $rows = @{}
    foreach ($r in $rules) {
        if ([string]$r.mitre -notmatch '^(T\d{4}(?:\.\d{3})?)\s+(.*)$') { continue }
        $tech = $Matches[1]; $name = $Matches[2]
        $tactics = @($r.tags | Where-Object { $_ -like "attack.*" -and $_ -notmatch '^attack\.t\d' } | ForEach-Object { $_.Substring(7) })
        foreach ($tac in $tactics) {
            $k = "$tac|$tech"
            if (-not $rows.ContainsKey($k)) { $rows[$k] = @{ Tactic = $tac; Tech = $tech; Name = $name; Rules = @() } }
            $rows[$k].Rules += [string]$r.id
        }
    }
    $sorted = $rows.Values | Sort-Object @{ Expression = { $i = [array]::IndexOf($order, $_.Tactic); if ($i -lt 0) { 99 } else { $i } } }, @{ Expression = { $_.Tech } }
    $out = @("MITRE ATT&CK coverage: $(@($rows.Values | ForEach-Object { $_.Tech } | Sort-Object -Unique).Count) techniques, $($rules.Count) rules",
             ("{0,-21} {1,-10} {2,-34} {3,-36} {4}" -f "Tactic", "Technique", "Name", "Rules", "Validation"))
    foreach ($row in $sorted) {
        $name = if ($row.Name.Length -le 34) { $row.Name } else { $row.Name.Substring(0, 33) + "~" }
        $v = $valid["$($row.Tech)|$($row.Tactic)"]; if (-not $v) { $v = "unknown (layer not installed)" }
        $out += ("{0,-21} {1,-10} {2,-34} {3,-36} {4}" -f $row.Tactic, $row.Tech, $name, (($row.Rules | Sort-Object) -join ", "), $v)
    }
    $out += ""
    $out += "Full matrix: https://mitre-attack.github.io/attack-navigator/ -> Open Existing Layer -> Upload from local -> $(if ($layerPath) { $layerPath } else { 'integrations\attack\cybershield_layer.json' })"
    return ($out -join "`n")
}

function Get-CsReportIntegritySteps([string]$ReportPath) {
    $leaf = Split-Path -Leaf $ReportPath
    return "This file's SHA-256 is in $leaf.sha256 and sealed in the CyberShield audit vault`n" +
           "(a report cannot contain its own hash). Before relying on this report, from an elevated PowerShell:`n" +
           "1. (Get-FileHash '$leaf' -Algorithm SHA256).Hash.ToLower()  -> same value as in $leaf.sha256`n" +
           "2. cybershield_win.ps1 -VerifyReport '$leaf'                -> Vault: OK, matches the sealed digest`n" +
           "3. cybershield_win.ps1 -Verify                              -> the vault chain itself is intact`n" +
           "Any MISMATCH means the report was changed after it was exported: use the sealed original."
}

function Test-CsReport([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @{ Code = 2; Message = "Report not found: $Path" } }
    $leaf = Split-Path -Leaf $Path
    $digest = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLower()
    $out = @("File SHA-256: $digest"); $code = 0
    if (Test-Path -LiteralPath "$Path.sha256") {
        $side = (([System.IO.File]::ReadAllText("$Path.sha256")).Trim() -split '\s+')[0]
        if ($side -eq $digest) { $out += "Sidecar: OK" } else { $out += "Sidecar: MISMATCH"; $code = 1 }
    } else { $out += "Sidecar: absent" }
    $log = (Get-CsPaths).Log
    try { $text = [System.IO.File]::ReadAllText($log) }
    catch { $out += "Vault: not readable; run elevated to compare with the sealed digest."; return @{ Code = $code; Message = ($out -join "`n") } }
    $seals = @([regex]::Matches($text, "Report sealed: (\S+) SHA256:([0-9a-f]{64})") | Where-Object { $_.Groups[1].Value -eq $leaf } | ForEach-Object { $_.Groups[2].Value })
    if ($seals.Count -eq 0) { $out += "Vault: this report was never sealed (export it again from an elevated console)." }
    elseif ($seals -contains $digest) { $out += "Vault: OK, matches the sealed digest. Run -Verify to confirm the vault chain itself." }
    else { $out += "Vault: MISMATCH, the report was modified after sealing."; $code = 1 }
    return @{ Code = $code; Message = ($out -join "`n") }
}

# ------------------------------------------------------------------ triage console (WPF)

function Show-TriageConsole([hashtable]$Alert, $Cfg) {
    $iocs = Extract-IoCs $Alert.details
    $tip = @($iocs.IPs | Where-Object { Test-SafePublicIP $_ }) | Select-Object -First 1
    try {
        Add-Type -AssemblyName PresentationFramework
        [xml]$xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" Title="CyberShield DFIR" Height="640" Width="920" Background="#16181d" Foreground="#e6edf3" WindowStartupLocation="CenterScreen">
  <Grid Margin="12">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Border Grid.Row="0" Background="#1e2127" BorderBrush="#2f343f" BorderThickness="1" Padding="10" Margin="0,0,0,8">
      <DockPanel><TextBlock Name="LblTop" FontWeight="Bold"/><Border Name="BadgeSev" Background="#475569" Padding="8,2" HorizontalAlignment="Right"><TextBlock Name="LblSev" FontWeight="Bold" Foreground="White"/></Border></DockPanel>
    </Border>
    <TabControl Name="Tabs" Grid.Row="1" Background="#16181d" BorderBrush="#2f343f">
      <TabItem Name="Tab1"><StackPanel Margin="8">
        <Border Background="#1e2127" BorderBrush="#2f343f" BorderThickness="1" Padding="10" Margin="0,0,0,8"><TextBlock Name="TxtMeta" FontFamily="Consolas" FontSize="11" Foreground="#e6edf3" TextWrapping="Wrap"/></Border>
        <TextBlock Name="LblS1" FontWeight="Bold"/><TextBox Name="BoxS1" IsReadOnly="True" Background="#111317" Foreground="#e6edf3" FontFamily="Consolas" Padding="6" Margin="0,2,0,8"/>
        <TextBlock Name="LblS2" FontWeight="Bold"/><TextBox Name="BoxS2" IsReadOnly="True" Background="#111317" Foreground="#e6edf3" FontFamily="Consolas" Padding="6" Margin="0,2,0,8"/>
        <TextBlock Name="LblS3" FontWeight="Bold"/><TextBox Name="BoxS3" IsReadOnly="True" Background="#111317" Foreground="#e6edf3" FontFamily="Consolas" Padding="6" Margin="0,2,0,0"/>
      </StackPanel></TabItem>
      <TabItem Name="Tab2"><StackPanel Margin="8"><TextBox Name="BoxRam" IsReadOnly="True" Background="#111317" Foreground="#e6edf3" FontFamily="Consolas" Padding="8" Height="240" TextWrapping="Wrap"/></StackPanel></TabItem>
      <TabItem Name="Tab3"><StackPanel Margin="8"><TextBox Name="BoxCus" IsReadOnly="True" Background="#111317" Foreground="#e6edf3" FontFamily="Consolas" Padding="8" Height="320" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"/></StackPanel></TabItem>
    </TabControl>
    <DockPanel Grid.Row="2" Margin="0,6"><TextBlock Name="LblEdu" Foreground="#8b949e" FontSize="10"/><TextBlock Text="Designed with &#x2665; by jpg.fernandes@gmail.com" Foreground="#8b949e" FontSize="10" HorizontalAlignment="Right"/></DockPanel>
    <Border Grid.Row="3" Background="#1e2127" BorderBrush="#2f343f" BorderThickness="1" Padding="8">
      <DockPanel><Button Name="BtnClose" Background="#262b33" Foreground="#e6edf3" Padding="14,4"/><Button Name="BtnBlock" Background="#b62324" Foreground="White" FontWeight="Bold" Padding="14,4" Margin="8,0,0,0"/><Button Name="BtnExport" Background="#1f6feb" Foreground="White" FontWeight="Bold" Padding="14,4" HorizontalAlignment="Right"/></DockPanel>
    </Border>
  </Grid>
</Window>
"@
        $win = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
        $f = { param($n) $win.FindName($n) }
        $win.Title = "CyberShield DFIR v$script:CsVersion — SOC & Forensics Console"
        (& $f "LblTop").Text = "SECURITY OPERATIONS CENTER | INCIDENT TRIAGE & DFIR CONSOLE"
        $band = Get-CsSeverityBand $Alert.cvss
        (& $f "LblSev").Text = "$($band.Label) | SCORE $($Alert.cvss)"
        (& $f "BadgeSev").Background = (New-Object System.Windows.Media.BrushConverter).ConvertFromString($band.Background)
        (& $f "LblSev").Foreground = (New-Object System.Windows.Media.BrushConverter).ConvertFromString($band.Foreground)
        (& $f "LblEdu").Text = "EDUCATIONAL & LAB USE ONLY | MIT LICENSE"
        (& $f "Tab1").Header = "1. Summary & Containment"
        (& $f "Tab2").Header = "2. Volatile State"
        (& $f "Tab3").Header = "3. Chain of Custody"
        (& $f "TxtMeta").Text = "RULE: $($Alert.id) — $($Alert.title)`nDETECTED: $($Alert.timestamp) | HOST: $env:COMPUTERNAME`nSCORE: $($Alert.cvss)/10 [$($Alert.severity)] (rule-assigned, CVSS scale) | SLA: $($Alert.sla)`nMITRE: $($Alert.tactic) | $($Alert.mitre)`nCWE: $($Alert.cwe)`nSOURCE: $(($iocs.IPs) -join ', ') | USERS: $(($iocs.Users) -join ', ')`nGRC: $($Alert.compliance)$(if ($Alert.falsepositives) { "`nKNOWN FALSE POSITIVES: $($Alert.falsepositives)" })`n`nEVENT: $($Alert.details)"
        (& $f "LblS1").Text = "STEP 1 — Active sessions and network connections:"
        (& $f "BoxS1").Text = "qwinsta; Get-NetTCPConnection -State Established"
        (& $f "LblS2").Text = "STEP 2 — Containment in Windows Defender Firewall (elevated):"
        (& $f "BoxS2").Text = if ($tip) { "New-NetFirewallRule -DisplayName 'CyberShield-DFIR-Block-$tip' -Direction Inbound -RemoteAddress $tip -Action Block" } else { "No public IP to block: review the affected account (Get-LocalUser)." }
        (& $f "LblS3").Text = "STEP 3 — Verify the audit vault:"
        (& $f "BoxS3").Text = "powershell -ExecutionPolicy Bypass -File `"$env:ProgramFiles\CyberShield\cybershield_win.ps1`" -Verify"
        $ev = '$Case = "$HOME\Desktop\evidence\CASE-manual"'
        (& $f "BoxRam").Text = "$ev`nNew-Item -ItemType Directory -Force `"`$Case\01_IMMUTABLE_MASTER`", `"`$Case\02_WORKING_COPY`"`n# Most volatile first (ISO/IEC 27037 6.8; RFC 3227 2.1): 1 sessions, 2 neighbours and routes, 4 sessions and processes`nGet-NetTCPConnection | Out-File `"`$Case\01_IMMUTABLE_MASTER\volatile_network.txt`"`nGet-NetUDPEndpoint | Out-File `"`$Case\01_IMMUTABLE_MASTER\volatile_udp_endpoints.txt`"`nGet-NetNeighbor | Out-File `"`$Case\01_IMMUTABLE_MASTER\volatile_arp_cache.txt`"`nGet-NetRoute | Out-File `"`$Case\01_IMMUTABLE_MASTER\volatile_routes.txt`"`nquser | Out-File `"`$Case\01_IMMUTABLE_MASTER\volatile_sessions.txt`"`nGet-Process | Select Id,ProcessName,Path | Out-File `"`$Case\01_IMMUTABLE_MASTER\volatile_processes.txt`"`n`n# Hash at once (memory changes constantly; only the digest taken now proves the file was not altered later)`nGet-ChildItem `"`$Case\01_IMMUTABLE_MASTER\volatile_*`" | Get-FileHash -Algorithm SHA256 | ForEach-Object { `"`$(`$_.Hash.ToLower())  `$(Split-Path -Leaf `$_.Path)`" } | Add-Content `"`$Case\01_IMMUTABLE_MASTER\ACQUISITION.sha256`"`n`n# Process memory (manual, Sysinternals): procdump -ma <PID> `"`$Case\01_IMMUTABLE_MASTER`"`nGet-ChildItem `"`$Case\01_IMMUTABLE_MASTER\*.dmp`" | Get-FileHash -Algorithm SHA256 | ForEach-Object { `"`$(`$_.Hash.ToLower())  `$(Split-Path -Leaf `$_.Path)`" } | Add-Content `"`$Case\01_IMMUTABLE_MASTER\ACQUISITION.sha256`""
        (& $f "BoxCus").Text = "$ev`nGet-ChildItem `"`$Case\01_IMMUTABLE_MASTER`" -File | Get-FileHash -Algorithm SHA256 | ForEach-Object { `"`$(`$_.Hash.ToLower())  `$(Split-Path -Leaf `$_.Path)`" } | Set-Content `"`$Case\CHAIN-OF-CUSTODY.sha256`"`nCopy-Item `"`$Case\01_IMMUTABLE_MASTER\*`" `"`$Case\02_WORKING_COPY`"`nattrib +R `"`$Case\01_IMMUTABLE_MASTER\*`"`n`n" +
            $("# Report: the hash and the vault seal are done at export (elevated console); verify before handing it over:") +
            "`n`$Report = Get-ChildItem `"$(Get-CsEvidenceBase $Cfg)\SOC-Reports\*.html`" | Sort-Object LastWriteTime | Select-Object -Last 1`n" +
            "Get-Content `"`$(`$Report.FullName).sha256`"; (Get-FileHash `$Report.FullName -Algorithm SHA256).Hash.ToLower()`n" +
            "& `"$env:ProgramFiles\CyberShield\cybershield_win.ps1`" -VerifyReport `$Report.FullName"
        (& $f "BtnClose").Content = "Close"
        $btnBlock = & $f "BtnBlock"
        if ($tip) { $btnBlock.Content = "Block $tip" } else { $btnBlock.Visibility = "Collapsed" }
        $btnExport = & $f "BtnExport"; $tabs = & $f "Tabs"
        $labels = @("Export Incident Report", "Capture Volatile State & Export", "Seal Evidence & Export")
        $btnExport.Content = $labels[0]
        $tabs.Add_SelectionChanged({ $btnExport.Content = $labels[$tabs.SelectedIndex] })
        (& $f "BtnClose").Add_Click({ $win.Close() })
        $btnBlock.Add_Click({
            $ans = [System.Windows.MessageBox]::Show("Block all traffic to/from $tip in Windows Defender Firewall?", "CyberShield DFIR", "YesNo", "Warning")
            if ($ans -eq "Yes") { $r = Block-AttackerIP $tip; [System.Windows.MessageBox]::Show($r.Message, "CyberShield DFIR") | Out-Null }
        })
        $btnExport.Add_Click({
            $mode = @("incident", "volatile", "custody")[$tabs.SelectedIndex]
            try { $out = Export-ForensicBrief $mode $Alert; Start-Process $out }
            catch { [System.Windows.MessageBox]::Show("$_", "CyberShield DFIR") | Out-Null }
        })
        $win.ShowDialog() | Out-Null
    } catch {
        Write-Warning "Graphical console unavailable ($_); exporting the incident report instead."
        Export-ForensicBrief "incident" $Alert
    }
}

$CsDemoAlert = @{
    id = "cs-win-4625"; title = "Windows logon failures (demo)"; cvss = 6.5; severity = "MEDIUM"; sla = "15 min"
    tactic = "TA0006 Credential Access"; mitre = "T1110.001 Password Guessing"; cwe = "CWE-307"
    compliance = "ISO/IEC 27001:2022 A.8.5 | NIST CSF 2.0 DE.CM-09"; timestamp = ""
    details = "5 events within 60s (group: 185.220.101.42). Last: An account failed to log on. Account Name: admin Source Network Address: 185.220.101.42"
}

# ------------------------------------------------------------------ entry point

if ($MyInvocation.InvocationName -eq ".") { return }   # dot-sourced: functions only

if ($Verify) { exit (Verify-AuditVault) }
if ($Coverage) { Write-Host (Get-CsCoverage); exit 0 }
if ($VerifyReport) { $r = Test-CsReport $VerifyReport; Write-Host $r.Message; exit $r.Code }
if ($Block) { $r = Block-AttackerIP $Block; Write-Host $r.Message; if ($r.Ok) { exit 0 } else { exit 1 } }
if ($Monitor) { Invoke-CsMonitor; exit 0 }
if ($Intel) { Show-CsIntel; exit 0 }
if ($Custody) { $r = Get-CsCustodyText $Custody; Write-Host $r.Text; exit $r.Code }
if ($CustodyTransfer) {
    if (-not $To) { Write-Host "Add -To DIR (where the case is copied) and -Purpose `"why`"."; exit 1 }
    $r = Invoke-CsCustodyTransfer $CustodyTransfer $To $Purpose; Write-Host ($r.Lines -join "`n"); if ($r.Ok) { exit 0 } else { exit 1 }
}
if ($Volatile) {
    if (-not (Test-CsAdmin)) { Write-Host "Run from an elevated PowerShell: several steps (packet capture, Security log, drivers) need it."; exit 1 }
    if (-not (Test-Path -LiteralPath $Volatile -PathType Container)) { Write-Host "[ERROR] $Volatile not found: is the disk connected?"; exit 1 }
    if ($Pcap -and ($Pcap -lt 1 -or $Pcap -gt $CsPcapMaxSeconds)) { Write-Host "[ERROR] -Pcap takes 1 to $CsPcapMaxSeconds seconds."; exit 1 }
    if ($Pcap -and (Get-CsApprovalProblem $ApprovedBy $ApprovalRef)) { Write-Host "[ERROR] $(Get-CsApprovalProblem $ApprovedBy $ApprovalRef) Nothing was collected."; exit 1 }
    $out = Export-ForensicBrief "volatile" @{ id = "manual"; title = "Volatile state collection" } $Volatile $Pcap @{ By = $ApprovedBy; Ref = $ApprovalRef }
    Write-Host "Report: $out"; exit 0
}
if ($List -or $Triage) {
    $alerts = @(Get-CsAlerts ([Math]::Max($Index, 10)))
    if ($alerts.Count -eq 0) { Write-Host "No queued alerts."; exit 0 }
    if ($List) {
        $i = 0
        foreach ($a in $alerts) { $i++; Write-Host ("{0,3}  {1}  [{2,-8}] {3,4}  {4}  {5}" -f $i, $a.timestamp, $a.severity, $a.cvss, $a.id, $a.title) }
        exit 0
    }
    if ($Index -lt 1 -or $Index -gt $alerts.Count) { Write-Host "Only $($alerts.Count) alerts are queued."; exit 1 }
    Show-TriageConsole $alerts[$Index - 1] (Get-CsConfig) | Out-Null
    exit 0
}
if ($Demo) {
    $d = $CsDemoAlert.Clone(); $d.timestamp = Get-UtcStamp
    Show-TriageConsole $d (Get-CsConfig) | Out-Null
    exit 0
}
Get-Help $PSCommandPath -Detailed | Out-Host
