# Windows engine tests (no Pester needed). Run: pwsh -File tests/test_windows.ps1   (or powershell.exe for 5.1)
$ErrorActionPreference = "Stop"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("cs_test_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
$env:CYBERSHIELD_VAULT_DIR = Join-Path $tmp "vault"
$env:CYBERSHIELD_EVIDENCE_DIR = Join-Path $tmp "evidence"

. (Join-Path $PSScriptRoot "..\windows\cybershield_win.ps1")   # must only load functions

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
        $hit = $winRules | Where-Object { [int]$_.event_id -eq [int]$s.event_id -and (Test-CsRuleKeywords $_ ([string]$s.message) $f) } |
            Sort-Object -Property @{ Expression = { [double]$_.cvss }; Descending = $true } | Select-Object -First 1
        $got = if ($hit) { [string]$hit.id } else { "" }
        $want = if ($s.expect) { [string]$s.expect } else { "" }
        Assert ($got -eq $want) "corpus: $($s.note) (expected '$want', got '$got')"
        $n++
    }
    Assert ($n -ge 10) "corpus contains the Windows samples ($n)"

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
    Assert ($manifest.Count -eq 4 -and $ok) "custody manifest (3 volatile files + ACQUISITION.sha256) matches working copy"
    $cov = Get-CsCoverage
    Assert ($cov -like "*T1110.001*" -and $cov -like "*cs-win-4625*" -and $cov -like "*Windows: samples*") "-Coverage lists techniques, rules and validation"
} finally {
    Get-ChildItem $tmp -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { $_.IsReadOnly = $false }
    Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failed -gt 0) { Write-Host "$script:failed test(s) failed"; exit 1 }
Write-Host "All Windows engine tests passed."
