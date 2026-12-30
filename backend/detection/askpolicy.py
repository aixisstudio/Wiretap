"""Local application verdict lifetimes / Durées des décisions par application."""

import ipaddress
import json
import os
import re
import unicodedata
import tempfile
import time
import secrets
from pathlib import Path

import psutil


def reusable(app):
    """Shared brokers and common interpreters cannot identify their callers."""
    name = os.path.basename(app).lower()
    return bool(app) and not re.fullmatch(
        r"(?:pasta|passt)(?:[.\-].*)?|(?:python|pypy|ruby|perl|php|lua|node|java)"
        r"[0-9.]*|nodejs|bash|dash|sh|zsh|wine(?:64)?|flatpak|bwrap|xdg-dbus-proxy",
        name)


def executable(process):
    link = f"/proc/{process.pid}/exe"
    before = os.stat(link)
    name = os.readlink(link)
    uid = process.uids().effective
    current = os.stat(link)
    if ((before.st_dev, before.st_ino, before.st_ctime_ns) !=
            (current.st_dev, current.st_ino, current.st_ctime_ns)
            or not name.startswith("/") or name.endswith(" (deleted)")
            or any(unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in name)
            or not process.is_running() or process.uids().effective != uid):
        return "", None
    # Invalidate old pathname-only grants and ordinary file replacements.
    return (f"{uid}@{current.st_dev:x}.{current.st_ino:x}.{current.st_ctime_ns:x}:{name}",
            (process.pid, process.create_time()))


class SocketBatch:
    """One snapshot per protocol per received batch / Un instantané par protocole et par lot."""

    def __init__(self):
        self.by_proto = {}

    def __call__(self, src, sport, dst, dport, proto):
        if proto not in self.by_proto:
            table = {}
            try:
                for c in psutil.net_connections(kind=proto.lower()):
                    if c.laddr:
                        table.setdefault(c.laddr.port, []).append(c)
            except (OSError, ValueError, psutil.Error):
                table = {}
            self.by_proto[proto] = table
        return owner(src, sport, dst, dport, proto, self.by_proto[proto].get(sport, ()))


def owner(src, sport, dst, dport, proto, connections=None):
    """Match a fresh socket tuple, never an old port alone. Best effort.
    Résolution par socket actuelle, jamais par un ancien port seul."""
    def address(ip):
        value = ipaddress.ip_address(ip.split("%")[0])
        return getattr(value, "ipv4_mapped", None) or value

    try:
        matches = []
        if connections is None:
            connections = psutil.net_connections(kind=proto.lower())
        for c in connections:
            if not c.laddr or c.laddr.port != sport:
                continue
            local = address(c.laddr.ip)
            if local != address(src) and not local.is_unspecified:
                continue
            if c.raddr:
                if c.raddr.port != dport or address(c.raddr.ip) != address(dst):
                    continue
            elif proto != "UDP":
                continue
            matches.append(c.pid)
        if len(matches) == 1 and matches[0]:
            return executable(psutil.Process(matches[0]))
    except (OSError, ValueError, psutil.Error):
        pass
    return "", None


class Rules:
    """Used under AskMode._lock. / Utilisé sous le verrou AskMode."""
    def __init__(self, path=None):
        self.path = path
        self.entries = {}
        self.instances = {}
        self.ids = {}
        try:
            self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except OSError:
            self.boot = ""
        if path and path.exists():
            for row in json.loads(path.read_text()):
                app, dst, port, proto, allow, boot = row
                if (type(allow) is not bool or not isinstance(app, str) or not app
                        or not isinstance(dst, str) or type(port) is not int
                        or (boot is not None and not isinstance(boot, str))
                        or len(self.entries) >= 4096
                        or not ((dst, port, proto) == ("*", 0, "*") or
                                (proto in ("TCP", "UDP") and 0 < port <= 65535
                                 and str(ipaddress.ip_address(dst)) == dst))):
                    raise ValueError("Invalid Ask policy")
                if boot is None or (self.boot and boot == self.boot):
                    self.entries[(app, dst, port, proto)] = (allow, boot, None)

    def save(self):
        if not self.path:
            return
        rows = [[*key, allow, boot] for key, (allow, boot, _) in self.entries.items()
                if boot != ""]
        with tempfile.NamedTemporaryFile(dir=self.path.parent, mode="w", delete=False) as out:
            tmp = Path(out.name)
            try:
                json.dump(rows, out)
                out.close()
                tmp.replace(self.path)
            finally:
                tmp.unlink(missing_ok=True)

    def inspect(self):
        now = time.monotonic()
        result = []
        active = set()

        def add(key, instance, allow, life, expires=None):
            pair = key, instance
            active.add(pair)
            if pair not in self.ids:
                self.ids[pair] = secrets.token_hex(16)
            app, dst, port, proto = key
            result.append(dict(id=self.ids[pair], process=app, remote_ip=dst, remote_port=port,
                               proto=proto, allow=allow, lifetime=life, pid=instance[0] if instance else None,
                               seconds_left=max(0, int(expires-now)) if expires else None))

        for key, (allow, boot, deadline) in list(self.entries.items()):
            if deadline and deadline <= now:
                del self.entries[key]
                continue
            life = "permanent" if boot is None else "boot" if boot else "session"
            add(key, None, allow, life, deadline)
        for (key, instance), allow in self.instances.items():
            add(key, instance, allow, "exit")
        self.ids = {k: v for k, v in self.ids.items() if k in active}
        return result

    def revoke(self, token):
        for pair, current in list(self.ids.items()):
            if token != current:
                continue
            key, instance = pair
            if instance:
                self.instances.pop(pair, None)
            elif key in self.entries:
                old = self.entries.pop(key)
                if old[1] != "":
                    try:
                        self.save()
                    except OSError:
                        self.entries[key] = old
                        raise
            else:
                return False
            del self.ids[pair]
            return True
        return False

    def set(self, key, allow, life, instance):
        minutes = 0
        if life == "10m":
            minutes = 10
        elif re.fullmatch(r"ttl_[1-9][0-9]{0,3}", life):
            minutes = int(life[4:])
            if minutes > 1440:
                raise ValueError("Maximum duration is 1440 minutes")
        elif life not in ("session", "exit", "boot", "permanent"):
            raise ValueError("Invalid lifetime")
        if life == "exit" and not instance:
            raise ValueError("No process identity")
        if life == "exit":
            if len(self.instances) >= 4096 and (key, instance) not in self.instances:
                raise ValueError("Ask instance limit reached")
            self.ids.pop((key, instance), None)
            self.instances[(key, instance)] = allow
            return
        if life == "boot" and not self.boot:
            raise ValueError("Boot ID unavailable")
        if len(self.entries) >= 4096 and key not in self.entries:
            raise ValueError("Ask rule limit reached")
        old = self.entries.get(key)
        boot = {"boot": self.boot, "permanent": None}.get(life, "")
        deadline = time.monotonic() + minutes * 60 if minutes else None
        self.entries[key] = (allow, boot, deadline)
        if boot != "" or (old and old[1] != ""):
            try:
                self.save()
            except OSError:
                if old:
                    self.entries[key] = old
                else:
                    del self.entries[key]
                raise

        # A failed durable write leaves the previous decision revocable.
        self.ids.pop((key, None), None)

    @staticmethod
    def ended(instances):
        """Check each process generation once, outside the packet lock."""
        gone = set()
        for pid, started in instances:
            try:
                process = psutil.Process(pid)
                if process.create_time() != started or process.status() == psutil.STATUS_ZOMBIE:
                    gone.add((pid, started))
            except psutil.NoSuchProcess:
                gone.add((pid, started))
            except (psutil.Error, OSError, ValueError):
                # Inaccessible is not evidence that the process exited.
                continue
        return gone

    def prune(self, gone):
        for pair in list(self.instances):
            if pair[1] in gone:
                del self.instances[pair]
                self.ids.pop(pair, None)
        now = time.monotonic()
        for key, (_, _, deadline) in list(self.entries.items()):
            if deadline is not None and deadline <= now:
                del self.entries[key]
                self.ids.pop((key, None), None)

    def lookup(self, key, instance):
        for candidate in (key, (key[0], "*", 0, "*")):
            if (candidate, instance) in self.instances:
                return self.instances[(candidate, instance)]
            row = self.entries.get(candidate)
            if row:
                allow, _, deadline = row
                if deadline and time.monotonic() >= deadline:
                    del self.entries[candidate]
                    self.ids.pop((candidate, None), None)
                else:
                    return allow
        return None

    def clear(self, durable=False):
        if durable and self.path:
            self.path.unlink(missing_ok=True)
        self.ids.clear()
        self.instances.clear()
        self.entries = {k: v for k, v in self.entries.items() if not durable and v[1] != ""}
