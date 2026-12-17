

# --------------------------------------------------------------------------- process lineage (v4.25)

class ProcessLineage:
    """Who started whom: the chain of parent processes of a detection's process, from /proc while it still runs and
    from the audit records of programs started in login sessions (key cs_exec) when it has already ended."""

    def __init__(self, maxlen=5000, proc="/proc"):
        self.procs = {}                       # pid -> {"ppid", "comm", "exe", "title"}
        self.serials = {}                     # audit serial -> pid (to attach the PROCTITLE record)
        self.order = deque(maxlen=maxlen)
        self.proc = proc

    def observe(self, line):
        if line.startswith("type=SYSCALL") and " syscall=59 " in line and "success=yes" in line:
            m = re.search(r"msg=audit\([0-9.]+:(\d+)\).* ppid=(\d+) pid=(\d+) .*comm=\"([^\"]*)\" exe=\"([^\"]*)\"", line)
            if m:
                serial, ppid, pid = m.group(1), int(m.group(2)), int(m.group(3))
                if len(self.order) == self.order.maxlen:
                    self.procs.pop(self.order[0], None)
                self.order.append(pid)
                self.procs[pid] = {"ppid": ppid, "comm": m.group(4), "exe": m.group(5), "title": ""}
                self.serials[serial] = pid
                if len(self.serials) > 2 * self.order.maxlen:
                    self.serials.clear()
        elif line.startswith("type=PROCTITLE"):
            m = re.search(r"msg=audit\([0-9.]+:(\d+)\): proctitle=(\S+)", line)
            if m and m.group(1) in self.serials:
                pid = self.serials.pop(m.group(1))
                if pid in self.procs:
                    self.procs[pid]["title"] = _decode_proctitle(m.group(2))
                    return pid                    # the program's start is complete (with its command line)
        return None

    def _live(self, pid):
        try:
            with open(f"{self.proc}/{pid}/stat", "r", encoding="utf-8", errors="replace") as f:
                stat = f.read()
            comm = stat[stat.index("(") + 1:stat.rindex(")")]
            ppid = int(stat[stat.rindex(")") + 2:].split()[1])
            with open(f"{self.proc}/{pid}/cmdline", "rb") as f:
                title = f.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
            return {"ppid": ppid, "comm": comm, "title": title}
        except (OSError, ValueError, IndexError):
            return None

    def chain(self, pid, depth=10):
        """'systemd(1) > sshd(812) > bash(6190) > python3 /tmp/x.py(6204)', oldest first; '' if unknown."""
        out, seen = [], set()
        while pid and pid not in seen and len(out) < depth:
            seen.add(pid)
            p = self._live(pid) or self.procs.get(pid)
            if not p:
                out.append(f"?({pid})")
                break
            label = (p.get("title") or p.get("comm") or "?")[:60]
            out.append(f"{label}({pid})")
            if pid == 1:
                break
            pid = p.get("ppid")
        return " > ".join(reversed(out)) if len(out) > 1 or (out and not out[0].startswith("?")) else ""


def _decode_proctitle(value):
    v = value.strip('"')
    if re.fullmatch(r"[0-9A-Fa-f]+", v) and len(v) % 2 == 0:
        try:
            return bytes.fromhex(v).replace(b"\0", b" ").decode("utf-8", "replace").strip()
        except ValueError:
            pass
    return v


def alert_lineage(lineage, alert, line=None):
    """Process tree of a detection; when the process itself was not recorded (e.g. rm run by sudo), its parent's
    chain plus the process named in the record."""
    text = line or alert.get("details", "")
    pid = alert_pid(alert, text)
    if not pid:
        return ""
    tree = lineage.chain(pid)
    if not tree:
        m = re.search(r"\bppid=(\d+)", text)
        c = re.search(r'\bcomm="([^"]*)"', text)
        base = lineage.chain(int(m.group(1))) if m else ""
        tree = f"{base} > {c.group(1) if c else '?'}({pid})" if base else ""
    return tree


def alert_pid(alert, line=None):
    """The process a detection is about: pid= of an audit record, PID="..." of OpenSnitch."""
    text = line or alert.get("details", "")
    m = re.search(r"(?<![a-z])pid=(\d+)", text) or re.search(r'\bPID="(\d+)"', text)
    return int(m.group(1)) if m else None
