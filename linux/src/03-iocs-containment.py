

# --------------------------------------------------------------------------- IoCs & containment

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")


# Target account: the account being logged into / switched to.
TARGET_RE = re.compile(r"(?:(?<![A-Za-z])user=|\bUSER=|for invalid user |for user |\bfor |\(to |Account Name:\s*)([A-Za-z0-9._-]+)")
# Acting account: who ran sudo/su or requested the authentication.
ACTOR_RE = re.compile(r"(?:\bruser=|\blogname=)([A-Za-z0-9._-]+)|(?:\bsudo(?:\[\d+\])?:\s+|\(to [A-Za-z0-9._-]+\) )([A-Za-z0-9._-]+)")


def extract_iocs(text):
    ips = []
    for match in IPV4_RE.findall(text) + IPV6_RE.findall(text):
        try:
            ip_obj = ipaddress.ip_address(match)
        except ValueError:
            continue
        if not ip_obj.is_loopback and not ip_obj.is_unspecified and str(ip_obj) not in ips:
            ips.append(str(ip_obj))
    targets = [m for m in TARGET_RE.findall(text) if m not in ("invalid", "user")]
    actors = [a or b for a, b in ACTOR_RE.findall(text)]
    cmds = list(dict.fromkeys(re.findall(r"COMMAND=([^\n;]+)", text)))
    return {"ips": ips, "users": list(dict.fromkeys(targets)), "actors": list(dict.fromkeys(actors)),
            "commands": [c.strip()[:120] for c in cmds]}


def blockable_ip(value):
    """Returns an ip_address only if it is a valid, globally routable unicast address."""
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast:
        return None
    return ip


def block_ip_safely(ip_str, cfg, runner=subprocess.run):
    ip = blockable_ip(ip_str)
    if ip is None:
        return False, f"Safety guardrail: refused to block a non-public or invalid address ({sanitize_field(ip_str, 64)})."
    if os.geteuid() != 0:
        return False, f"Containment needs root. Run: sudo cybershield --block {ip}"
    if not shutil.which("ufw"):
        return False, "UFW is not installed; no rule was added."
    try:
        # 'prepend' puts the deny before existing allow rules (e.g. 'allow 22'), so it actually takes effect.
        runner(["ufw", "prepend", "deny", "from", str(ip), "to", "any"], check=True,
               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
    except Exception as e:  # noqa: BLE001 - report any failure to the analyst
        return False, f"Containment failed: {e}"
    append_tamper_evident_log(cfg, 7.0, "CONTAINED", "M1037 Filter Network Traffic", f"UFW containment applied: blocked {ip}")
    return True, f"{ip} blocked in UFW (prepended deny rule) and recorded in the audit vault."
