# Windows engine tests (no Pester needed). Run: pwsh -File tests/test_windows.ps1   (or powershell.exe for 5.1)
$ErrorActionPreference = "Stop"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("cs_test_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
$env:CYBERSHIELD_VAULT_DIR = Join-Path $tmp "vault"
$env:CYBERSHIELD_EVIDENCE_DIR = Join-Path $tmp "evidence"

. (Join-Path $PSScriptRoot "..\windows\cybershield_win.ps1")   # must only load functions


# Off Windows (pwsh on Linux), the Windows-only cmdlets and programs are replaced by fakes with realistic output, so the
# logic (order, digests, custody, deviations) is tested here; on Windows (CI) the real ones run.
$onWindows = ($PSVersionTable.PSVersion.Major -le 5) -or $IsWindows
$script:icaclsRights = @()
if (-not $onWindows) {
    $script:fakeSys = Join-Path $tmp "System32"
    New-Item -ItemType Directory -Path $script:fakeSys | Out-Null
    foreach ($exe in "quser.exe", "netstat.exe", "wevtutil.exe", "pktmon.exe", "icacls.exe") { [System.IO.File]::WriteAllText((Join-Path $script:fakeSys $exe), "fake $exe") }
    function Get-CsSystemTool([string]$Name) { $p = Join-Path $script:fakeSys $Name; if (Test-Path -LiteralPath $p) { return $p }; return "" }
    function Invoke-CsNative([string]$Path, [string[]]$Arguments) {
        switch (Split-Path -Leaf $Path) {
            "quser.exe" { return " USERNAME  SESSIONNAME  ID  STATE`r`n>alice     console      1   Active`r`n" }
            "netstat.exe" { return "IPv4 Statistics`r`n  Packets Received = 12345`r`n" }
            "wevtutil.exe" { if ($Arguments[1] -eq "Security") { [System.IO.File]::WriteAllText($Arguments[2], "ElfFile"); return "" }; return "[Unavailable: exit code 15] The specified channel could not be found." }
            "pktmon.exe" {
                if ($Arguments[0] -eq "start") { $script:etl = $Arguments[-1]; return "Logger Parameters:" }
                if ($Arguments[0] -eq "stop") { [System.IO.File]::WriteAllBytes($script:etl, [byte[]](1, 2, 3)); return "Flushing logs..." }
                if ($Arguments[0] -eq "etl2pcap") { [System.IO.File]::WriteAllBytes($Arguments[3], [byte[]](10, 13)); return "Processed 3 packets" }
            }
            "icacls.exe" { $script:icaclsRights += @($Arguments[2]); return "processed file: $($Arguments[0])" }
        }
        return "[Unavailable: unknown program]"
    }
    function Test-CsAdmin { return $true }
    function Get-CsRegValue([string]$Key, [string]$Name) {
        if ($Key -like "*WOW6432Node*") { return $null }
        if ($Name -eq "AppInit_DLLs") { return "C:\lab\hide.dll" }
        if ($Name -eq "LoadAppInit_DLLs") { return 1 }
        return $null
    }
    function Get-NetTCPConnection { [pscustomobject]@{ LocalAddress = "192.0.2.10"; LocalPort = 49812; RemoteAddress = "198.51.100.7"; RemotePort = 443; State = "Established"; OwningProcess = 4242; CreationTime = (Get-Date) } }
    function Get-NetUDPEndpoint { [pscustomobject]@{ LocalAddress = "0.0.0.0"; LocalPort = 5353; OwningProcess = 1200; CreationTime = (Get-Date) } }
    function Get-NetNeighbor { [pscustomobject]@{ InterfaceAlias = "Ethernet"; IPAddress = "192.0.2.1"; LinkLayerAddress = "00-00-5E-00-53-01"; State = "Reachable" } }
    function Get-DnsClientCache { throw "The DNS Client service is not running." }
    function Get-NetRoute { [pscustomobject]@{ DestinationPrefix = "0.0.0.0/0"; NextHop = "192.0.2.1"; InterfaceAlias = "Ethernet"; RouteMetric = 0 } }
    function Get-NetAdapter { [pscustomobject]@{ Name = "Ethernet"; InterfaceDescription = "Example NIC"; Status = "Up"; MacAddress = "00-00-5E-00-53-10"; PromiscuousMode = $false; LinkSpeed = "1 Gbps" } }
    function Get-NetIPAddress { [pscustomobject]@{ InterfaceAlias = "Ethernet"; IPAddress = "192.0.2.10"; PrefixLength = 24; AddressFamily = "IPv4" } }
    function Get-CimInstance([string]$ClassName) {
        switch ($ClassName) {
            "Win32_Process" { [pscustomobject]@{ ProcessId = 4242; ParentProcessId = 800; Name = "powershell.exe"; CreationDate = (Get-Date); ExecutablePath = "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"; CommandLine = "powershell -enc AAAA" } }
            "Win32_Service" { [pscustomobject]@{ Name = "EventLog"; State = "Running"; StartMode = "Auto"; ProcessId = 1200; PathName = "svchost.exe -k LocalServiceNetworkRestricted"; StartName = "LocalSystem" } }
            "Win32_SystemDriver" { [pscustomobject]@{ Name = "tcpip"; PathName = "C:\Windows\system32\drivers\tcpip.sys"; State = "Running"; StartMode = "Boot" } }
        }
    }
    function Get-NetFirewallProfile { [pscustomobject]@{ Name = "Domain"; Enabled = $true; DefaultInboundAction = "Block"; DefaultOutboundAction = "Allow"; LogBlocked = "True"; LogFileName = "%systemroot%\system32\LogFiles\Firewall\pfirewall.log" } }
    function Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = "Normal"; RealTimeProtectionEnabled = $true; AntivirusSignatureVersion = "1.401.0.0"; AntivirusSignatureLastUpdated = (Get-Date); IsTamperProtected = $true } }
    function Get-WinEvent([string]$ListLog) {
        if ($ListLog -eq "Security" -or $ListLog -eq "System") { return [pscustomobject]@{ RecordCount = 10; FileSize = 69632; MaximumSizeInBytes = 20971520; LogMode = "Circular"; LastWriteTime = (Get-Date) } }
        throw "There is not an event log on the localhost computer that matches `"$ListLog`"."
    }
    function Get-AuthenticodeSignature([string]$LiteralPath) {
        $st = if ($LiteralPath -like "*quser*") { "HashMismatch" } else { "Valid" }
        return [pscustomobject]@{ Status = $st; SignerCertificate = [pscustomobject]@{ Subject = "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" } }
    }
}

$script:failed = 0
function Assert([bool]$Cond, [string]$Name) {
    if ($Cond) { Write-Host "[PASS] $Name" } else { Write-Host "[FAIL] $Name"; $script:failed++ }
}

try {
    Assert ($null -ne (Get-Command Test-SafePublicIP -ErrorAction SilentlyContinue)) "dot-sourcing loads functions without running the entry point"

    foreach ($good in "8.8.8.8", "185.220.101.42", "2a01:4f8::1") { Assert (Test-SafePublicIP $good) "public IP accepted: $good" }
    foreach ($bad in "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1",
                     "203.0.113.5", "8.8.8", "1", "::1", "fe80::1", "fd00::1", "2001:db8::1", "::ffff:192.168.1.1", "garbage") {
        Assert (-not (Test-SafePublicIP $bad)) "guardrail refuses: $bad"
    }

    $i = Extract-IoCs "An account failed to log on. Account Name: - Account Name: admin Source Network Address: 185.220.101.42 at 11:45:00"
    Assert (($i.IPs -join ",") -eq "185.220.101.42") "IoC IP extraction ignores timestamps"
    Assert (($i.Users -join ",") -eq "admin") "IoC user extraction skips '-'"

    # Vault: empty -> chain -> tamper -> truncation
    New-Item -ItemType Directory -Path $env:CYBERSHIELD_VAULT_DIR | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $env:CYBERSHIELD_VAULT_DIR ".vault.key"), ("b" * 64))
    Assert ((Test-CsVault).Code -eq 0) "empty vault verifies"
    Write-TamperEvidentLog 8.8 "CRITICAL" "T1190" "Payload: `$(calc.exe); id" | Out-Null
    Write-TamperEvidentLog 6.0 "MEDIUM" "T1548" "line`r`n[2026] forged | PREV_HASH:0000" | Out-Null
    Write-TamperEvidentLog 5.0 "LOW" "T0000" "third" | Out-Null
    $r = Test-CsVault
    Assert ($r.Code -eq 0 -and $r.Message -like "*HMAC*") "HMAC chain verifies ($($r.Message))"
    $log = Join-Path $env:CYBERSHIELD_VAULT_DIR "cybershield-audit.log"
    $lines = [System.IO.File]::ReadAllLines($log)
    Assert ($lines.Count -eq 3) "CRLF injection cannot add vault lines"

    $orig = [System.IO.File]::ReadAllText($log)
    $edited = $lines.Clone(); $edited[0] = $edited[0].Replace("CRITICAL", "LOW")
    [System.IO.File]::WriteAllText($log, (($edited -join "`n") + "`n"))
    Assert ((Test-CsVault).Code -eq 2) "edited entry detected"

    [System.IO.File]::WriteAllText($log, (($lines[0..1] -join "`n") + "`n"))
    $r = Test-CsVault
    Assert ($r.Code -eq 2 -and $r.Message -like "*head records 3*") "truncation detected"
    [System.IO.File]::WriteAllText($log, $orig)
    Assert ((Test-CsVault).Code -eq 0) "restored vault verifies"

    # Correlation
    $rule = [pscustomobject]@{ id = "cs-win-4625"; title = "t"; cvss = 6.5; severity = "MEDIUM"; event_id = 4625
                               threshold = [pscustomobject]@{ count = 3; window_sec = 60; group_by = "ip" } }
    $t0 = Get-Date; $fired = @()
    for ($n = 0; $n -lt 7; $n++) {
        $al = Submit-CsCorrelation (ConvertTo-CsAlert $rule "Failed logon Source Network Address: 185.220.101.42") ($t0.AddSeconds($n))
        if ($al) { $fired += $n }
    }
    Assert (($fired -join ",") -eq "2,5") "threshold fires every 3 events (got $($fired -join ','))"

    # Keyword exclusions
    $r4672 = [pscustomobject]@{ keywords_none = @("Account Name:`t`tSYSTEM") }
    Assert (-not (Test-CsRuleKeywords $r4672 "Subject: Account Name:`t`tSYSTEM")) "keywords_none excludes SYSTEM"
    Assert (Test-CsRuleKeywords $r4672 "Subject: Account Name:`t`talice") "keywords_none keeps other accounts"

    # Alert queue & profile threshold
    Invoke-CsProcessAlert @{ min_cvss = 7.0 } @{ id = "low"; cvss = 3.0; severity = "LOW"; mitre = "T"; title = "low"; details = "" }
    Invoke-CsProcessAlert @{ min_cvss = 7.0 } @{ id = "high"; cvss = 9.0; severity = "HIGH"; mitre = "T"; title = "high"; details = ""; threshold = $rule.threshold }
    $q = @(Get-CsAlerts 10)
    Assert ($q.Count -eq 1 -and $q[0].id -eq "high") "only alerts above min_cvss are queued"
    $siem = @([System.IO.File]::ReadAllLines((Join-Path $env:CYBERSHIELD_VAULT_DIR "cybershield-siem.jsonl")) | ForEach-Object { $_ | ConvertFrom-Json })
    Assert (@($siem | Where-Object { $_.rule_id -eq "low" }).Count -eq 1) "SIEM export names the rule even below the queue threshold"

    # Rules file
    $rules = Get-Content (Join-Path $PSScriptRoot "..\rules\sigma_rules.json") -Raw | ConvertFrom-Json
    $win = @($rules | Where-Object { $_.platform -eq "windows" })
    Assert ($win.Count -ge 4 -and -not ($win | Where-Object { -not $_.event_id })) "windows rules have event_id"

    # Detection corpus: the same labelled samples as tests/test_rules_corpus.py, through the real matcher
    $winRules = @($rules | Where-Object { $_.platform -eq "windows" })
    $n = 0
    foreach ($line in [System.IO.File]::ReadAllLines((Join-Path $PSScriptRoot "samples\windows_events.jsonl"))) {
        if (-not $line.Trim()) { continue }
        $s = $line | ConvertFrom-Json
        $f = @{}
        foreach ($p in $s.fields.PSObject.Properties) { $f[$p.Name] = [string]$p.Value }
        $ch = if ($s.channel) { [string]$s.channel } else { "Security" }
        $hit = Find-CsMatchingRule $winRules $ch ([int]$s.event_id) ([string]$s.message) $f
        $got = if ($hit) { [string]$hit.id } else { "" }
        $want = if ($s.expect) { [string]$s.expect } else { "" }
        Assert ($got -eq $want) "corpus: $($s.note) (expected '$want', got '$got')"
        $n++
    }
    Assert ($n -ge 10) "corpus contains the Windows samples ($n)"

    # v6.5: local threat indicators (feeds only, nothing looked up online)
    $intelDir = Join-Path $tmp "intel"
    New-Item -ItemType Directory -Path $intelDir | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $intelDir "cert.txt"), "# CERT list`n198.51.100.7`nevil.example.com, kit`nE3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`nnot an indicator`n")
    $bundle = '{"type":"bundle","objects":[{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = ''203.0.113.9''] OR [domain-name:value = ''c2.example.org'']"},{"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = ''192.0.2.1'' AND network-traffic:dst_port = 22]"}]}'
    [System.IO.File]::WriteAllText((Join-Path $intelDir "isac.json"), $bundle)
    $ind = Read-CsIndicators $intelDir
    Assert ($ind["198.51.100.7"][0] -eq "ipv4" -and $ind["evil.example.com"][1] -eq "cert") "intel: .txt feed read"
    Assert ($ind.ContainsKey("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) "intel: hashes are kept in lower case"
    Assert ($ind.ContainsKey("203.0.113.9") -and $ind.ContainsKey("c2.example.org") -and -not $ind.ContainsKey("192.0.2.1")) "intel: STIX equality patterns joined by OR only"
    $hits = @(Find-CsIndicators "DestinationIp=198.51.100.7 query www.Evil.Example.com" $ind)
    Assert (((($hits | ForEach-Object { $_.V }) | Sort-Object) -join ",") -eq "198.51.100.7,evil.example.com") "intel: IPs and domains (with subdomains) found in an event"
    $script:CsIntel = $ind; $script:CsIntelSeen = @{}; $script:CsLastFire = @{}
    $als = @(Invoke-CsIntelCheck $winRules @{ min_cvss = 0.0 } "Microsoft-Windows-Sysmon/Operational/3" "DestinationIp=198.51.100.7" $t0 | Where-Object { $_ })
    Assert ($als.Count -eq 1 -and $als[0].id -eq "cs-win-intel") "intel: a match raises cs-win-intel"
    $again = @(Invoke-CsIntelCheck $winRules @{ min_cvss = 0.0 } "Microsoft-Windows-Sysmon/Operational/3" "DestinationIp=198.51.100.7" $t0.AddSeconds(60) | Where-Object { $_ })
    Assert ($again.Count -eq 0) "intel: the same indicator in the same log is reported once per 10 minutes"

    # v6.5: file integrity of the Startup folders and scheduled tasks
    $su = Join-Path $tmp "Startup"; $tk = Join-Path $tmp "Tasks"
    New-Item -ItemType Directory -Path $su, $tk | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $tk "Existing"), "<Task/>")
    $targets = @(@{ Path = $su; Category = "startup" }, @{ Path = $tk; Category = "task" })
    $first = @(Invoke-CsFimScan $winRules @{ min_cvss = 0.0 } $targets | Where-Object { $_ })
    Assert ($first.Count -eq 0 -and (Test-Path (Get-CsFimBaselinePath))) "fim: the first scan only records the baseline"
    [System.IO.File]::WriteAllText((Join-Path $su "upd.lnk"), "x")
    [System.IO.File]::WriteAllText((Join-Path $tk "Existing"), "<Task><Exec/></Task>")
    $script:CsLastFire = @{}
    $ch = @(Invoke-CsFimScan $winRules @{ min_cvss = 0.0 } $targets | Where-Object { $_ })
    $ids = (($ch | ForEach-Object { $_.id }) | Sort-Object) -join ","
    Assert ($ids -eq "cs-win-fim-startup,cs-win-fim-task") "fim: a Startup file and a changed task raise their rules ($ids)"
    Remove-Item (Join-Path $su "upd.lnk")
    $gone = @(Compare-CsFim (Read-CsFimBaseline) (Get-CsFimSnapshot $targets (Read-CsFimBaseline)))
    Assert ($gone.Count -eq 1 -and $gone[0].Change -eq "REMOVED") "fim: a removed file is reported"

    # Alert details and brute-force grouping come from EventData fields, not from the localized message
    $d = Format-CsEventDetails 4625 @{ TargetUserName = "admin"; IpAddress = "185.220.101.42"; LogonType = "3" } "Uma conta falhou."
    $i = Extract-IoCs $d
    Assert (($i.IPs -join ",") -eq "185.220.101.42" -and ($i.Users -join ",") -eq "admin") "details built from fields ($d)"
    $r4625 = $winRules | Where-Object { $_.id -eq "cs-win-4625" }
    $script:CsWindows = @{}
    $fired = @()
    for ($k = 0; $k -lt 6; $k++) {
        $ip = if ($k -eq 2) { "198.51.100.7" } else { "185.220.101.42" }
        $al = ConvertTo-CsAlert $r4625 "EventID=4625" "Security/4625" @{ IpAddress = $ip }
        if (Submit-CsCorrelation $al ($t0.AddSeconds($k))) { $fired += $k }
    }
    Assert (($fired -join ",") -eq "5") "brute force counts per IpAddress field (got $($fired -join ','))"

    # Report export escapes HTML and seals custody
    $alert = @{ id = "cs-win-4625"; title = "<script>alert(1)</script>"; cvss = 6.5; severity = "MEDIUM"; details = "from 185.220.101.42" }
    $html = Export-ForensicBrief "custody" $alert
    $content = [System.IO.File]::ReadAllText($html)
    Assert ($content -notlike "*<script>alert(1)*" -and $content -like "*&lt;script&gt;*") "HTML report escapes alert fields"
    $side = [System.IO.File]::ReadAllText("$html.sha256").Trim()
    Assert ($side -eq "$((Get-FileHash -LiteralPath $html -Algorithm SHA256).Hash.ToLower())  $(Split-Path -Leaf $html)") "Report has a sha256sum-format sidecar"
    $check = Test-CsReport $html
    Assert ($check.Message -like "*Sidecar: OK*" -and $check.Code -eq 0) "Test-CsReport accepts an untouched report"
    Assert ($content -like "*Report integrity*") "HTML report explains how to verify it"
    [System.IO.File]::AppendAllText($html, "x")
    Assert ((Test-CsReport $html).Code -eq 1) "Test-CsReport flags an edited report"
    $case = Get-ChildItem $env:CYBERSHIELD_EVIDENCE_DIR -Directory | Where-Object { $_.Name -like "CASE-cs-win-4625-*" } | Select-Object -First 1
    $acq = [System.IO.File]::ReadAllLines((Join-Path $case.FullName "01_IMMUTABLE_MASTER\ACQUISITION.sha256"))
    Assert ($acq.Count -ge 2 -and $acq[0] -match "^[0-9a-f]{64}  volatile_") "Volatile files hashed at acquisition"
    $manifest = [System.IO.File]::ReadAllLines((Join-Path $case.FullName "01_IMMUTABLE_MASTER\CHAIN-OF-CUSTODY.sha256"))
    $ok = $true
    foreach ($row in $manifest) {
        $d, $name = $row -split "  ", 2
        if ((Get-FileHash (Join-Path $case.FullName "02_WORKING_COPY\$name") -Algorithm SHA256).Hash.ToLower() -ne $d) { $ok = $false }
    }
    Assert ($manifest.Count -eq ($acq.Count + 2) -and $ok) "custody manifest (every exhibit + ACQUISITION.log and .sha256) matches working copy ($($manifest.Count))"

    # v7.0: the volatile state most volatile first, each exhibit with its custody fields (NIST SP 800-86 3.1.2)
    $vm = Join-Path $tmp "vcase\01_IMMUTABLE_MASTER"
    New-Item -ItemType Directory -Force -Path $vm | Out-Null
    $pcapSec = if ($onWindows) { 3 } else { 1 }
    $noAp = Save-CsVolatile (New-Item -ItemType Directory -Force -Path (Join-Path $tmp "noap\01_IMMUTABLE_MASTER")).FullName $null 2
    Assert (@($noAp.Rows | Where-Object { $_.file -like "volatile_capture*" }).Count -eq 0 -and @($noAp.Notes | Where-Object { $_ -like "Step 3: no packet capture: Recording traffic needs approval*" }).Count -eq 1) "capture: no approval, no capture, and the report says why"
    Assert ((Get-CsApprovalProblem "owner" "") -like "*-ApprovalRef*" -and (Get-CsApprovalProblem ("x" * 121) "r") -and -not (Get-CsApprovalProblem "Duty manager" "INC-42")) "capture: approval fields are required and bounded"
    $acqV = Save-CsVolatile $vm $null $pcapSec @{ By = "Duty manager"; Ref = "INC-42" }
    $files = @($acqV.Rows | ForEach-Object { $_.file })
    Assert ($files[0] -eq "volatile_network.txt" -and $files[1] -eq "volatile_udp_endpoints.txt") "volatile: active sessions first ($($files[0..1] -join ', '))"
    Assert ($files.IndexOf("volatile_arp_cache.txt") -lt $files.IndexOf("volatile_sessions.txt") -and $files.IndexOf("volatile_processes.csv") -lt [Math]::Max($files.IndexOf("volatile_network_counters.txt"), $files.IndexOf("volatile_eventlogs.txt"))) "volatile: ARP before sessions, processes before counters and logs"
    Assert ($files[-1] -eq "volatile_tool_check.txt" -and $acqV.Steps.Count -eq 7) "volatile: seven steps, tool check last"
    $logLines = [System.IO.File]::ReadAllLines((Join-Path $vm "ACQUISITION.log"))
    Assert ($logLines[0] -like "*| exhibit`tutc`tfile`tbytes`tsha256`tcommand`tcollected_by`tsource`ttool`ttool_sha256`tstored_on`tstarted_utc") "custody: the log has the same columns as Linux"
    Assert (-not ($logLines | Select-Object -Skip 1 | Where-Object { ($_ -split "`t").Count -ne 12 })) "custody: every row has twelve fields"
    $chk = Test-CsMaster $vm
    Assert ($chk.Ok.Count -eq $files.Count -and $chk.Changed.Count -eq 0) "custody: every exhibit matches its acquisition digest ($($chk.Ok.Count))"
    Assert (-not (Get-ChildItem -LiteralPath $vm -File | Where-Object { $files -contains $_.Name -and -not $_.IsReadOnly })) "custody: exhibits are read-only once hashed"
    Assert ($acqV.Rows[0].source -like "*: TCP connection table*" -and $acqV.Rows[0].stored_on) "custody: from where and where kept are recorded"
    $unreadable = @($files | Where-Object { try { [void](Get-FileHash -LiteralPath (Join-Path $vm $_) -Algorithm SHA256 -ErrorAction Stop); $false } catch { $true } })
    Assert ($unreadable.Count -eq 0) "custody: every protected exhibit can still be read and hashed ($($unreadable -join ', '))"
    Assert ($CsDenyChange -notmatch "\(W[,)]" -and $CsDenyChange -notmatch "[(,]S[,)]" -and $CsDenyChange -like "*DE*") "custody: the protection denies changes and deletion, never SYNCHRONIZE (which reading needs)"
    if (-not $onWindows) { Assert (@($script:icaclsRights | Select-Object -Unique) -join "" -eq $CsDenyChange) "custody: icacls is given exactly those rights" }
    $tc = [System.IO.File]::ReadAllText((Join-Path $vm "volatile_tool_check.txt"))
    Assert ($tc -like "*Authenticode*" -and $tc -like "*Limits:*") "tool check: signatures and their limits"
    if ($onWindows) {
        Assert ($tc -like "*netstat.exe*OK: valid signature, Microsoft Corporation*") "tool check (real Windows): netstat.exe has a valid Microsoft signature"
        $pc = @($acqV.Rows | Where-Object { $_.file -eq "volatile_capture.etl" })
        Assert ($pc.Count -eq 1 -or @($acqV.Notes | Where-Object { $_ -like "Step 3:*pktmon*" }).Count -ge 1) "pktmon (real Windows): a capture, or a note saying why not"
        Write-Host "  (real Windows) exhibits: $($files -join ', ')"
        Write-Host "  (real Windows) deviations: $($acqV.Notes -join ' | ')"
    } else {
        Assert ($files -notcontains "volatile_dns_cache.txt" -and @($acqV.Notes | Where-Object { $_ -like "Step 2: volatile_dns_cache.txt not collected*" }).Count -eq 1) "deviation: a failed optional step is recorded, not kept"
        $pc = @($acqV.Rows | Where-Object { $_.file -eq "volatile_capture.etl" })
        Assert ($pc.Count -eq 1 -and $pc[0].started_utc -and $files -contains "volatile_capture.pcapng") "pktmon: capture kept as ETL and pcapng, with its start time"
        Assert ($files -contains "eventlog_Security.evtx" -and @($acqV.Notes | Where-Object { $_ -like "Step 7: System not exported*" }).Count -eq 1) "step 7: event logs exported, failures recorded"
        Assert (@($acqV.Notes | Where-Object { $_ -like "*AppInit_DLLs forces*" }).Count -eq 1) "tool check: AppInit_DLLs is a warning"
        Assert (@($acqV.Notes | Where-Object { $_ -like "quser*HashMismatch*" }).Count -eq 1) "tool check: a bad signature is a warning"
        Assert (@($acqV.Notes | Where-Object { $_ -like "Step 5: open files*" }).Count -eq 1) "deviation: no lsof on Windows is said, not hidden"
        Assert (@($acqV.Notes | Where-Object { $_ -like "Step 7: Microsoft-Windows-Sysmon/Operational is not present*Sysmon is not installed*" }).Count -eq 1) "deviation: a missing Sysmon log is said, not skipped silently"
    }
    # PowerShell 7's generated proxy for a Windows-only module is not the program: the real module is checked
    $realMod = Join-Path $tmp "ConfigDefender.psd1"; [System.IO.File]::WriteAllText($realMod, "@{}")
    $origModuleFile = ${function:Get-CsModuleFile}
    function Get-CsModuleFile([string]$Name) { if ($Name -eq "ConfigDefender") { return $realMod }; return "" }
    Assert ((Resolve-CsModulePath "C:\Users\x\AppData\Local\Temp\remoteIpMoProxy_ConfigDefender_1.0_localhost_ba5c\remoteIpMoProxy_ConfigDefender_1.0_localhost_ba5c.psm1") -eq $realMod) "tool check: a PowerShell 7 module proxy resolves to the real module"
    Assert ((Resolve-CsModulePath $realMod) -eq $realMod -and (Resolve-CsModulePath (Join-Path $tmp "none.psm1")) -eq "") "tool check: other module paths are kept as they are"
    ${function:Get-CsModuleFile} = $origModuleFile
    if (@($acqV.Rows | Where-Object { $_.file -eq "volatile_capture.etl" }).Count) {
        $fa = @($acqV.Rows | ForEach-Object { $_.file })
        Assert ($fa.IndexOf("volatile_capture_approval.txt") -ge 0 -and $fa.IndexOf("volatile_capture_approval.txt") -lt $fa.IndexOf("volatile_capture.etl")) "capture: the approval is an exhibit written before the capture"
        $apt = [System.IO.File]::ReadAllText((Join-Path $vm "volatile_capture_approval.txt"))
        Assert ($apt -like "*approved_by`tDuty manager*" -and $apt -like "*approval_ref`tINC-42*" -and $apt -like "*does not verify*") "capture: who approved, the reference and the limits are recorded"
    }
    $html = ConvertTo-CsEvidenceHtml $acqV
    Assert (-not $acqV.Approval -or $html -like "*Approved by Duty manager; reference: INC-42*") "report: the approval is in the report"
    Assert ($html -like "*Order of collection*" -and $html -like "*Deviations from procedure*" -and $html -like "*NetFlow*") "report: order, exhibits and deviations"

    # v7.0: custody transfer, refusal of changed evidence, and the custody view
    $dest = Join-Path $tmp "nas"; New-Item -ItemType Directory -Path $dest | Out-Null
    $vcase = Split-Path -Parent $vm
    $t1 = Invoke-CsCustodyTransfer $vcase $dest "Copy to the NAS for analysis"
    Assert ($t1.Ok -and $t1.Lines[0] -like "[[]OK[]] vcase:*") "transfer: copied and checked on arrival ($($t1.Lines[0]))"
    $copy = Join-Path $dest "vcase"
    Assert (([System.IO.File]::ReadAllLines((Join-Path $vcase "CUSTODY.log")) -join "|") -eq ([System.IO.File]::ReadAllLines((Join-Path $copy "CUSTODY.log")) -join "|")) "transfer: the same row in the case and in the copy"
    Assert ([System.IO.File]::ReadAllText((Get-CsPaths).Log) -like "*Custody transfer: vcase FILES:*") "transfer: recorded in the vault"
    $view = Get-CsCustodyText $copy
    Assert ($view.Code -eq 0 -and $view.Text -like "*INTEGRITY NOW: $($files.Count) of $($files.Count)*" -and $view.Text -like "*Copy to the NAS for analysis*") "custody view: integrity now and movements"
    Assert ((Invoke-CsCustodyTransfer $vcase $dest "Second copy").Lines[0] -like "*already exists*") "transfer: never overwrites"
    Assert ((Invoke-CsCustodyTransfer $vcase $dest "").Lines[0] -like "*-Purpose*") "transfer: the purpose is required"
    $victim = Get-Item -LiteralPath (Join-Path $copy "01_IMMUTABLE_MASTER\volatile_network.txt")
    $victim.IsReadOnly = $false; [System.IO.File]::AppendAllText($victim.FullName, "lab tamper")
    $dest2 = Join-Path $tmp "nas2"; New-Item -ItemType Directory -Path $dest2 | Out-Null
    $t2 = Invoke-CsCustodyTransfer $copy $dest2 "Altered copy must be refused"
    Assert (-not $t2.Ok -and $t2.Lines[0] -like "*1 changed*" -and -not (Test-Path (Join-Path $dest2 "vcase"))) "transfer: changed evidence is refused"
    Assert ([System.IO.File]::ReadAllText((Get-CsPaths).Log) -like "*Custody check failed: vcase CHANGED:1*") "transfer: the failed check is in the vault"
    Assert ((Get-CsCustodyText $copy).Code -eq 2) "custody view: a changed exhibit is an error"
    $cov = Get-CsCoverage
    Assert ($cov -like "*T1110.001*" -and $cov -like "*cs-win-4625*" -and $cov -like "*Windows: samples*") "-Coverage lists techniques, rules and validation"
} finally {
    if ($onWindows) { try { & icacls.exe $tmp /remove:d "*S-1-1-0" /T /C /Q 2>&1 | Out-Null } catch { } }   # the exhibits' delete protection
    Get-ChildItem $tmp -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { try { $_.IsReadOnly = $false } catch { } }
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failed -gt 0) { Write-Host "$script:failed test(s) failed"; exit 1 }
Write-Host "All Windows engine tests passed."
