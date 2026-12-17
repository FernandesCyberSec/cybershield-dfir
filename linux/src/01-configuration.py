

# --------------------------------------------------------------------------- configuration

def load_config(path=None):
    cfg = {"min_cvss": 0.0, "net_log_dir": "", "vault_log": VAULT_LOG,
           "key_file": "", "tlp": "TLP:AMBER", "evidence_dir": "", "watch_paths": [],
           "auto_open_min_cvss": DEFAULT_AUTO_OPEN}
    try:
        with open(path or CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            cfg.update(data)
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as e:
        warn(f"ignoring unreadable config: {e}")
    return cfg


def vault_paths(cfg):
    log = cfg.get("vault_log") or VAULT_LOG
    d = os.path.dirname(os.path.abspath(log))
    return {"log": log, "dir": d, "head": log + ".head",
            "siem": os.path.join(d, "cybershield-siem.jsonl"),
            "alerts": os.path.join(d, "cybershield-alerts.jsonl"),
            "key": cfg.get("key_file") or os.path.join(d, ".vault.key")}


def load_vault_key(cfg):
    """Returns (key_bytes_or_None, status) with status in {'ok', 'absent', 'denied'}."""
    try:
        with open(vault_paths(cfg)["key"], "rb") as f:
            key = f.read().strip()
        return (key, "ok") if key else (None, "absent")
    except FileNotFoundError:
        return None, "absent"
    except PermissionError:
        return None, "denied"


def chain_digest(line, key=None):
    data = (line + "\n").encode("utf-8")
    if key:
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()
