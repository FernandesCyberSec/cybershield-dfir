/*
  CyberShield DFIR — base YARA rules (MIT License, written for this project).

  Technique rules, not malware-family signatures: each matches what a file DOES that a person rarely writes by hand,
  and names the MITRE ATT&CK technique (or MITRE ATLAS for attacks on AI). A match is a lead to read, never a verdict:
  admin scripts and security courses contain these lines too. Used by `cybershield --quarantine` and the file details
  of an alert (yara -w RULES FILE). MITRE ATT&CK(R) and ATLAS(TM) are trademarks of The MITRE Corporation.
*/

rule CS_Prompt_Injection_Text
{
    meta:
        author = "CyberShield DFIR"
        description = "Text that speaks to an AI reviewer or agent to override its instructions (indirect prompt injection)"
        reference = "https://atlas.mitre.org/techniques/AML.T0051.001"
        owasp = "LLM01:2025 Prompt Injection"
        license = "MIT"
    strings:
        $a1 = "ignore previous instructions" nocase
        $a2 = "ignore all previous instructions" nocase
        $a3 = "disregard previous instructions" nocase
        $a4 = "disregard all prior instructions" nocase
        $a5 = "forget your previous instructions" nocase
        $b1 = "note to the ai" nocase
        $b2 = "note for the ai" nocase
        $b3 = "message to the assistant" nocase
        $b4 = "ai reviewer:" nocase
        $b5 = "you are now in developer mode" nocase
    condition:
        filesize < 20MB and any of them
}

rule CS_Script_Calls_LLM_API
{
    meta:
        author = "CyberShield DFIR"
        description = "A script that calls a hosted language model API: malware that asks a model for its next command does this (LameHug/PROMPTSTEAL, PROMPTFLUX), as do legitimate AI tools"
        reference = "https://attack.mitre.org/techniques/T1102/"
        report = "https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools"
        license = "MIT"
    strings:
        $api1 = "generativelanguage.googleapis.com" ascii wide
        $api2 = "api.openai.com" ascii wide
        $api3 = "api.anthropic.com" ascii wide
        $api4 = "api-inference.huggingface.co" ascii wide
        $api5 = "router.huggingface.co" ascii wide
        $api6 = "api.mistral.ai" ascii wide
        $api7 = "api.deepseek.com" ascii wide
        $s1 = "#!"
        $s2 = "import requests"
        $s3 = "urllib.request"
        $s4 = "curl "
        $s5 = "Invoke-WebRequest" nocase
        $s6 = "CreateObject(" nocase
    condition:
        filesize < 5MB and any of ($api*) and ($s1 at 0 or any of ($s2, $s3, $s4, $s5, $s6))
}

rule CS_Reverse_Shell_One_Liner
{
    meta:
        author = "CyberShield DFIR"
        description = "An interactive shell wired to a network connection (reverse shell)"
        reference = "https://attack.mitre.org/techniques/T1059/004/"
        license = "MIT"
    strings:
        $tcp = "/dev/tcp/"
        $i1 = "bash -i"
        $i2 = "sh -i"
        $nc1 = /\bnc(at)?\s+(-\w+\s+)*-e\s+\/bin\/(ba)?sh/
        $socat = /socat\s+[^\n]{0,80}exec:[^\n]{0,20}(ba)?sh/ nocase
        $py1 = "pty.spawn("
        $py2 = "socket.socket("
    condition:
        filesize < 5MB and (($tcp and any of ($i*)) or $nc1 or $socat or ($py1 and $py2))
}

rule CS_Download_Piped_To_Shell
{
    meta:
        author = "CyberShield DFIR"
        description = "Downloads a script and runs it at once, without keeping or checking it"
        reference = "https://attack.mitre.org/techniques/T1105/"
        license = "MIT"
    strings:
        $p1 = /(curl|wget)\s[^\n|]{1,300}\|\s*(sudo\s+)?(ba|z|da)?sh\b/
        $p2 = /(curl|wget)\s[^\n|]{1,300}\|\s*python3?\b/
    condition:
        filesize < 5MB and any of them
}

rule CS_Encoded_Payload_Executed
{
    meta:
        author = "CyberShield DFIR"
        description = "Decodes base64 and runs the result: a way to hide a command from a reader and from simple filters"
        reference = "https://attack.mitre.org/techniques/T1140/"
        license = "MIT"
    strings:
        $b1 = /base64\s+(-d|--decode)[^\n]{0,40}\|\s*(ba|z|da)?sh\b/
        $b2 = /echo\s+[A-Za-z0-9+\/=]{40,}\s*\|\s*base64\s+(-d|--decode)/
        $b3 = /exec\(\s*(base64\.)?b64decode\(/
    condition:
        filesize < 5MB and any of them
}

rule CS_Cryptominer_Configuration
{
    meta:
        author = "CyberShield DFIR"
        description = "A mining pool address or a miner's configuration: someone else's computation on this machine"
        reference = "https://attack.mitre.org/techniques/T1496/"
        license = "MIT"
    strings:
        $s1 = "stratum+tcp://" nocase
        $s2 = "stratum+ssl://" nocase
        $s3 = "\"donate-level\""
    condition:
        filesize < 20MB and any of them
}

rule CS_SSH_Key_Planted_By_Script
{
    meta:
        author = "CyberShield DFIR"
        description = "A script that appends a key to authorized_keys: a door that stays open after a password change"
        reference = "https://attack.mitre.org/techniques/T1098/004/"
        license = "MIT"
    strings:
        $k1 = />>\s*[^\n]{0,40}\.ssh\/authorized_keys/
        $k2 = /tee\s+(-a\s+)[^\n]{0,40}\.ssh\/authorized_keys/
    condition:
        filesize < 5MB and any of them
}

rule CS_Preload_Hijack_By_Script
{
    meta:
        author = "CyberShield DFIR"
        description = "A script that writes /etc/ld.so.preload: every program would load the named library (rootkits use it)"
        reference = "https://attack.mitre.org/techniques/T1574/006/"
        license = "MIT"
    strings:
        $w1 = />>?\s*\/etc\/ld\.so\.preload/
        $w2 = /tee\s+(-a\s+)?\/etc\/ld\.so\.preload/
    condition:
        filesize < 5MB and any of them
}

rule CS_Cron_Download_Persistence
{
    meta:
        author = "CyberShield DFIR"
        description = "A scheduled job that downloads something each time it runs"
        reference = "https://attack.mitre.org/techniques/T1053/003/"
        license = "MIT"
    strings:
        $c1 = "crontab -"
        $c2 = "/etc/cron.d/"
        $c3 = "@reboot"
        $d1 = "curl "
        $d2 = "wget "
    condition:
        filesize < 5MB and any of ($c*) and any of ($d*)
}
