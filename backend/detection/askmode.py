"""
Wiretap — interactive ask-on-first-connect (Linux NFQUEUE) / demande
interactive à la première connexion (NFQUEUE Linux).

EN: Hold NEW outbound TCP SYN and UDP packets on Linux queue 7.
    A prompt has its own ID. Only a resolved application may reuse a decision.
FR: Retenir les SYN TCP et UDP sortants NEW sur la file Linux 7.
    Chaque demande a son identifiant. Seule une application identifiée
    peut réutiliser une décision.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import platform
import secrets
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from procutils import spawn_kwargs

from .askhealth import Ownership
from .askpolicy import Rules, SocketBatch, owner, reusable

logger = logging.getLogger(__name__)

_QUEUE_NUM = 7
_MAX_PENDING = 512
# EN: Cap on remembered verdicts — long-running hosts see endless fresh
#     (ip, port) pairs via ephemeral ports, so keep only the most recent
#     decisions (dict order = insertion order).
# FR: Borne des verdicts retenus — un hôte longue durée voit défiler des
#     paires (ip, port) sans fin via les ports éphémères ; on ne garde que
#     les décisions récentes (ordre du dict = ordre d'insertion).
_MAX_DECIDED = 65_536
_DEFAULT_TIMEOUT = 15.0


def available() -> tuple[bool, str]:
    """EN: Linux + root + iptables — the NFQUEUE client is pure Python
    (nfqueue.py) so no extra package is needed anymore.
    FR: Linux + root + iptables — le client NFQUEUE est en pur Python
    (nfqueue.py), aucun paquet supplémentaire requis."""
    if platform.system().lower() != "linux":
        return False, "NFQUEUE is linux-only (windows/macOS need kernel " \
                      "callouts — see contrib/)"
    if os.geteuid() != 0:
        return False, "needs root (CAP_NET_ADMIN) for iptables + NFQUEUE"
    if shutil.which("iptables") is None:
        return False, "iptables binary not found"
    if os.path.exists("/proc/net/if_inet6") and not shutil.which("ip6tables"):
        return False, "IPv6 enabled but ip6tables binary not found"
    return True, ""


def _rules(exempt, include_lan):
    # EN: Populate our private chains before attaching them. RETURN resumes
    # the caller's OUTPUT policy. Never insert exemptions directly in OUTPUT.
    # FR: Préparer les chaînes privées avant de les raccorder. RETURN reprend
    # le traitement dans OUTPUT sans court-circuiter les règles existantes.
    chain = "WIRETAP_ASK"
    tables = [("iptables", 4, ["127.0.0.0/8"], ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])]
    if os.path.exists("/proc/net/if_inet6"):
        tables.append(("ip6tables", 6, ["::1/128"], ["fc00::/7", "fe80::/10"]))
    for tool, version, local, private in tables:
        cmd = [tool, "-w", "3"]
        yield cmd + ["-N", chain]
        append = cmd + ["-A", chain]
        yield append + ["-o", "lo", "-j", "RETURN"]
        if not include_lan:
            local.extend(private)
        local.extend(ip for ip in exempt if ipaddress.ip_network(ip).version == version)
        for ip in dict.fromkeys(local):
            yield append + ["-d", ip, "-j", "RETURN"]
        for proto in (["-p", "tcp", "--syn"], ["-p", "udp"]):
            yield append + proto + ["-m", "conntrack", "--ctstate", "NEW",
                                    "-j", "NFQUEUE", "--queue-num", str(_QUEUE_NUM)]
    for tool, *_ in tables:
        yield [tool, "-w", "3", "-A", "OUTPUT", "-j", chain]


@dataclass
class Pending:
    key: tuple
    instance: tuple | None
    source: tuple
    deadline: float
    packets: list = field(default_factory=list)


class AskMode:
    """EN: Owns the NFQUEUE verdict loop + pending-flow table.
    FR: Gère la boucle de verdict NFQUEUE + la table des flux en attente."""

    def __init__(self, on_ask: Callable[[dict], None],
                 timeout: float = _DEFAULT_TIMEOUT,
                 failopen: bool = False,
                 proc_lookup: Callable[[int, str], tuple] | None = None,
                 *, resolve=None, policy_path=None):
        self._on_ask = on_ask                # EN: emit ASK_VERDICT alert / FR: émet l'alerte
        # EN: socket→process resolver (the sniffer's ConnectionTable); it makes
        #     verdicts application-aware: the decided key carries the process
        #     name, so two apps hitting the same endpoint get independent
        #     permissions (issue #158). None → proc slot stays "".
        # FR: résolveur socket→processus (la ConnectionTable du sniffer) qui
        #     rend les verdicts application-aware : la clé de décision porte
        #     le nom du processus, donc deux apps vers le même endpoint ont
        #     des permissions indépendantes (issue #158). None → case vide.
        self._proc_lookup = proc_lookup
        self._resolve = resolve
        self._policy_path = policy_path
        self._rules = Rules()
        self._timeout = max(3.0, min(float(timeout), 120.0))
        self._failopen = failopen
        self._nfq = None                     # EN: NfqSocket / FR: NfqSocket
        self._thread: threading.Thread | None = None
        self._lifecycle = threading.RLock()
        self._error = ""
        self._running = False
        # EN: flow-key → [event, packet_id, ts] pending verdict;
        #     decided flow-key → allow verdict
        # FR: clé de flux → [event, id du paquet, ts] en attente ;
        #     clé décidée → verdict
        self._pending: dict[str, Pending] = {}
        self._decided: dict[tuple, bool] = {}
        self._lock = threading.Lock()
        self._rule_installed = False
        # EN: Rules planted by the last successful start() — needed so
        #     stop() can remove the complete set, not just the queue jump.
        # FR: Règles posées par le dernier start() réussi — nécessaire pour
        #     que stop() retire l'ensemble complet, pas seulement le saut.
        self._guard = None
        self._watch_stop = threading.Event()
        self._overflows = 0
        self._timeouts = 0
        self._failed_sends = 0
        self._installed: list[list[str]] = []
        # EN: IPs exempted from diversion at start (whitelist — "allow
        #     always" verdicts). Bounded; their delete-mirrors ride in
        #     _installed like every other rule.
        # FR: IPs exemptées du détournement au start (whitelist — verdicts
        #     « autoriser toujours »). Bornées ; leurs suppressions miroir
        #     voyagent dans _installed comme les autres règles.
        self._exempt: list[str] = []

    # ── lifecycle / cycle de vie ──────────────────────────────────────────

    def configure(self, timeout: float | None = None,
                  failopen: bool | None = None) -> None:
        """EN: Live-update timeout / fail-open policy from settings — takes
            effect on the next pending flow (no restart needed).
        FR: Met à jour à chaud timeout / fail-open depuis les réglages —
            effet au prochain flux en attente (pas de redémarrage)."""
        if timeout is not None:
            try:
                self._timeout = max(3.0, min(float(timeout), 120.0))
            except (TypeError, ValueError):
                pass
        if failopen is not None:
            self._failopen = bool(failopen)

    def start(self, exempt_ips: list | None = None, *, include_lan=False) -> tuple[bool, str]:
        with self._lifecycle:
            if self._running:
                if self._watch_stop.is_set():
                    return False, self._error or "Retry Ask cleanup before enabling"
                return True, ""
            if self._installed:
                self.stop()
                if self._installed:
                    return False, self._error
            ok, self._error = self._start(exempt_ips, include_lan)
            return ok, self._error

    def _start(self, exempt_ips, include_lan):
        ok, why = available()
        if not ok:
            return False, why
        # EN: Exempt IPs end up as `iptables -d <value>` argv — even
        #     without a shell, a crafted value could smuggle extra
        #     iptables flags. Only literal addresses/prefixes pass.
        # FR: Les IP exemptées deviennent `iptables -d <valeur>` — même
        #     sans shell, une valeur forgée pourrait injecter des options
        #     iptables. Seules des adresses/préfixes littéraux passent.
        try:
            self._rules = Rules(self._policy_path)
        except (OSError, ValueError, TypeError) as e:
            return False, f"Ask policy load failed: {e}"
        self._exempt = []
        for ip in (exempt_ips or [])[:64]:
            try:
                # EN: store the PARSER-PRODUCED form — the argv value is a
                #     normalized CIDR literal, not the raw input string.
                # FR: on stocke la forme NORMALISÉE par le parseur — la
                #     valeur argv est un littéral CIDR, pas l'entrée brute.
                self._exempt.append(
                    str(ipaddress.ip_network(str(ip), strict=False)))
            except ValueError:
                continue

        from .nfqueue import NfqSocket
        try:
            self._nfq = NfqSocket(_QUEUE_NUM)
            self._nfq.open()
            self._nfq.bind_queue()
        except Exception as e:                     # noqa: BLE001
            try:
                if self._nfq is not None:
                    self._nfq.close()
            finally:
                self._nfq = None
            return False, f"nfqueue bind failed: {e}"
        try:
            plan = list(_rules(self._exempt, include_lan))
            if self._policy_path and not self._exempt:
                guard = Ownership(self._policy_path, plan)
                old = guard.previous(_rules)
                if old and self._rollback_rules(old):
                    raise RuntimeError("Incomplete stale Ask cleanup")
                guard.path.unlink(missing_ok=True)
                guard.expected = {}
                self._guard = guard
            for cmd in plan:
                if self._guard and "OUTPUT" in cmd and not self._guard.expected:
                    self._guard.record(include_lan)
                subprocess.run(cmd, check=True, timeout=10, capture_output=True,
                               text=True, **spawn_kwargs())
                self._installed.append(cmd)
            self._rule_installed = True
            self._running = True
            self._thread = threading.Thread(target=self._run, args=(self._nfq,),
                                            daemon=True, name="wiretap-askmode")
            self._thread.start()
            if self._guard:
                self._watch_stop = threading.Event()
                threading.Thread(target=self._watch, args=(self._watch_stop,),
                                 daemon=True, name="wiretap-hook-check").start()
        except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as e:
            self.stop()
            detail = getattr(e, "stderr", None) or str(e)
            suffix = f" ({self._error})" if self._error else ""
            return False, f"Ask startup failed: {str(detail).strip()[:300]}{suffix}"
        return True, ""

    def _run(self, listener) -> None:
        try:
            while self._running and self._nfq is listener:
                self._expire()
                packets = listener.recv_packets(0.2)
                resolve = SocketBatch() if packets and self._resolve is owner else self._resolve
                for pid, payload in packets:
                    if not self._running or self._nfq is not listener:
                        return
                    self._handle(pid, payload, listener, resolve)
        except Exception as e:
            with self._lifecycle:
                if self._nfq is listener:
                    self.stop()
                    self._error = f"NFQUEUE stopped: {e} {self._error}".strip()
                    logger.warning("%s", self._error)

    @staticmethod
    def _rollback_rules(inserted, *, serving=False):
        # EN: Invert only successful operations. Detach first, delete chains last.
        # FR: Annuler uniquement les opérations réussies, détacher avant de supprimer.
        remaining = []
        for offset, cmd in enumerate(reversed(inserted)):
            rm = [{"-N": "-X", "-A": "-D", "-I": "-D"}.get(a, a) for a in cmd]
            try:
                subprocess.run(rm, timeout=10, check=True, capture_output=True,
                               **spawn_kwargs())
            except (OSError, subprocess.SubprocessError) as exc:
                logger.warning("Ask cleanup failed: %s", exc)
                # EN: Keep the listener and rules intact if still attached.
                # FR: Conserver le lecteur et les règles si la file reste reliée.
                if serving and "OUTPUT" in cmd:
                    return inserted[:len(inserted) - offset] + remaining[::-1]
                remaining.append(cmd)
        return remaining[::-1]

    def _watch(self, event):
        while not event.wait(10):
            with self._lifecycle:
                if event.is_set():
                    return
                self.check_hooks()
            self._prune_rules()

    def _prune_rules(self):
        with self._lock:
            rules = self._rules
            instances = {instance for _, instance in rules.instances}
        gone = Rules.ended(instances)
        with self._lock:
            if self._rules is rules:
                rules.prune(gone)

    def check_hooks(self):
        with self._lifecycle:
            if not self._running or not self._guard or self._watch_stop.is_set():
                return
            try:
                self._guard.remaining(self._installed, repair=True)
                if self._error.startswith("Ask hooks:"):
                    self._error = ""
            except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                self._error = f"Ask hooks: {exc}"
                logger.warning("%s", self._error)

    def stop(self) -> None:
        with self._lifecycle:
            # A failed ownership check must not let the watchdog reattach
            # rules after disable. Keep serving the queue until safe cleanup.
            self._watch_stop.set()
            if self._guard and self._running:
                try:
                    self._installed = self._guard.remaining(self._installed)
                except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                    self._error = f"Ask hooks: {exc}"
                    logger.warning("%s", self._error)
                    return
            serving = bool(self._running and self._thread and self._thread.is_alive()
                           and self._thread is not threading.current_thread())
            self._installed = self._rollback_rules(self._installed, serving=serving)
            if serving and any("OUTPUT" in cmd for cmd in self._installed):
                self._error = "Ask still attached. Retry disabling Ask before exiting."
                return
            if self._guard and not self._installed:
                try:
                    self._guard.path.unlink(missing_ok=True)
                except OSError:
                    logger.warning("Unable to remove Ask journal")
                self._guard = None
            self._rule_installed = any("OUTPUT" in cmd for cmd in self._installed)
            self._error = "Ask rule cleanup incomplete" if self._installed else ""
            self._running = False
            if self._thread and self._thread.is_alive() and self._thread is not threading.current_thread():
                self._thread.join(timeout=1)
            self._thread = None
            with self._lock:
                pending = list(self._pending.values())
                self._pending.clear()
                self._decided.clear()
                self._rules.clear()
                for ent in pending:
                    self._answer(ent, self._failopen)
            if self._nfq is not None:
                self._nfq.close()
                self._nfq = None

    # ── verdict path / chemin du verdict ─────────────────────────────────

    @staticmethod
    def _flow_key(payload: bytes) -> tuple | None:
        """EN: Extract (remote_ip, remote_port, proto) from the raw IPv4/6
        packet payload NFQUEUE hands us — only TCP/UDP outbound matters.
        FR: Extrait (ip, port, proto) du paquet brut NFQUEUE — TCP/UDP
        sortants seulement."""
        try:
            ver = payload[0] >> 4
            if ver == 4:
                ihl = (payload[0] & 0x0F) * 4
                proto = payload[9]
                dst = ".".join(str(b) for b in payload[16:20])
                l4 = payload[ihl:]
            elif ver == 6:
                proto = payload[6]
                dst = str(ipaddress.IPv6Address(payload[24:40]))
                l4 = payload[40:]
                for _ in range(8):
                    if proto not in (0, 43, 44, 51, 60):
                        break
                    size = 8 if proto == 44 else ((l4[1] + 2) * 4 if proto == 51
                                                  else (l4[1] + 1) * 8)
                    proto, l4 = l4[0], l4[size:]
            else:
                return None
            if len(l4) < 4:
                return None
            if proto == 6:
                sport = int.from_bytes(l4[0:2], "big")
                dport = int.from_bytes(l4[2:4], "big")
                # EN: only SYN (first) packets get asked; the rest of the
                #     handshake rides the stored decision.
                # FR: seuls les SYN (premiers paquets) interrogent ; le
                #     reste du handshake suit la décision stockée.
                if len(l4) > 13 and not (l4[13] & 0x02):
                    return None
                return (dst, dport, "TCP", sport)
            if proto == 17:
                sport = int.from_bytes(l4[0:2], "big")
                dport = int.from_bytes(l4[2:4], "big")
                return (dst, dport, "UDP", sport)
        except (IndexError, ValueError):
            return None
        return None

    def _handle(self, pid: int, payload: bytes, listener=None, resolve=None) -> None:
        raw = self._flow_key(payload)
        if not raw:
            self._verdict(pid, self._failopen)
            return
        dst, dport, proto, sport = raw
        src = str(ipaddress.ip_address(payload[12:16] if payload[0] >> 4 == 4 else payload[8:24]))
        proc, instance = "", None
        if self._resolve:
            proc, instance = (resolve or self._resolve)(src, sport, dst, dport, proto)
        elif self._proc_lookup:
            _, name = self._proc_lookup(sport, proto)
            proc = name or ""
        key = (proc, dst, dport, proto)
        with self._lock:
            if listener is not None and (not self._running or listener is not self._nfq):
                return
            verdict = self._rules.lookup(key, instance) if reusable(proc) else None
            if verdict is None and reusable(proc):
                verdict = self._decided.get(key)
            if verdict is not None:
                self._verdict(pid, verdict)
                return
            if sum(len(p.packets) for p in self._pending.values()) >= _MAX_PENDING:
                self._overflows += 1
                self._verdict(pid, self._failopen)
                return
            # EN: Keep every packet ID on retries. FR: Conserver chaque identifiant.
            source = (src, sport)
            for entry in self._pending.values():
                if (entry.key, entry.source, entry.instance) == (key, source, instance):
                    entry.packets.append(pid)
                    return
            token = secrets.token_hex(16)
            self._pending[token] = Pending(key, instance, source,
                                           time.monotonic() + self._timeout, [pid])
        self._on_ask({"type": "ASK_VERDICT", "remote_ip": dst,
                      "remote_port": dport, "proto": proto, "request_id": token,
                      "process": proc or None, "src_port": sport,
                      "timeout_s": int(self._timeout)})

    def _answer(self, entry, allow):
        for packet in entry.packets:
            self._verdict(packet, allow)

    def pending(self):
        """Live snapshot, independent of alert history / Instantané des demandes actives."""
        with self._lock:
            now = time.monotonic()
            return [{"request_id": token, "process": e.key[0] or None,
                     "remote_ip": e.key[1], "remote_port": e.key[2],
                     "proto": e.key[3], "src_port": e.source[1],
                     "packets": len(e.packets), "once_only": not reusable(e.key[0]),
                     "remaining_ms": int(1000 * (e.deadline - now))}
                    for token, e in self._pending.items() if e.deadline > now]

    def _expire(self):
        with self._lock:
            now = time.monotonic()
            for token, entry in list(self._pending.items()):
                if entry.deadline <= now:
                    self._timeouts += 1
                    del self._pending[token]
                    self._answer(entry, self._failopen)

    def policy(self, token=None):
        with self._lifecycle, self._lock:
            if not self._running and self._rules.path is None and self._policy_path:
                self._rules = Rules(self._policy_path)
            if token is not None:
                return self._rules.revoke(token)
            return self._rules.inspect()

    def reset_rules(self):
        with self._lifecycle, self._lock:
            if self._rules.path is None and self._policy_path:
                self._rules = Rules(self._policy_path)
            self._rules.clear(durable=True)
            self._decided.clear()

    def _remember(self, key: tuple, allow: bool) -> None:
        """EN: Record a verdict under the lock, evicting the oldest
            quarter once the cache overflows.
        FR: Mémoriser un verdict sous le verrou, en évinçant le quart le
            plus ancien une fois le cache plein. Caller holds _lock."""
        self._decided[key] = allow
        if len(self._decided) > _MAX_DECIDED:
            for k in list(self._decided)[:_MAX_DECIDED // 4]:
                del self._decided[k]

    def _verdict(self, pkt_id: int, allow: bool) -> None:
        """EN: Emit an NFQUEUE verdict, swallowing the races a concurrent
            stop() creates by closing the socket mid-verdict.
        FR: Émettre un verdict NFQUEUE en absorbant les courses créées par
            un stop() concurrent qui ferme le socket en plein verdict."""
        try:
            if self._nfq is not None:
                self._nfq.verdict(pkt_id, allow)
        except Exception:                          # noqa: BLE001 — stop() raced
            self._failed_sends += 1
            self._error = "Ask verdict delivery failed"

    def decide(self, remote_ip: str, remote_port: int, proto: str,
               allow: bool, process: str | None = None, remember: bool = True,
               request_id=None, life="session", all_destinations=False) -> bool:
        tail = (remote_ip, int(remote_port), (proto or "TCP").upper())
        with self._lock:
            failures = self._failed_sends
            matches = [(token, e) for token, e in self._pending.items()
                       if (request_id is None or token == request_id)
                       and e.key[1:] == tail and (process is None or e.key[0] == process)]
            if len(matches) != 1:
                return False
            token, e = matches[0]
            if e.deadline <= time.monotonic():
                del self._pending[token]
                self._answer(e, self._failopen)
                return False
            if remember and e.key[0] and not reusable(e.key[0]):
                raise ValueError("Shared executable requires a one-shot decision")
            if remember and e.key[0]:
                key = (e.key[0], "*", 0, "*") if all_destinations else e.key
                if self._resolve:
                    self._rules.set(key, bool(allow), life, e.instance)
                else:
                    self._remember(key, bool(allow))
            del self._pending[token]
            self._answer(e, bool(allow))
            # EN: Resolve existing matches too, respecting more specific rules.
            # FR: Traiter les demandes correspondantes en respectant les règles précises.
            if remember and e.key[0] and self._resolve:
                for other, item in list(self._pending.items()):
                    if item.key[0] != e.key[0] or item.deadline <= time.monotonic():
                        continue
                    if not all_destinations and item.key != e.key:
                        continue
                    if life == "exit" and item.instance != e.instance:
                        continue
                    if self._rules.lookup(item.key, item.instance) == bool(allow):
                        del self._pending[other]
                        self._answer(item, bool(allow))
            if self._failed_sends != failures:
                raise RuntimeError("Ask verdict delivery failed. Check saved rules.")
            return True

    def status(self) -> dict:
        with self._lock:
            return {"running": self._running, "error": self._error,
                    "queue": _QUEUE_NUM if self._rule_installed else None,
                    "pending": len(self._pending), "timed_out": self._timeouts,
                    "overflow": self._overflows, "send_errors": self._failed_sends,
                    "decided": (len(self._decided) + len(self._rules.entries)
                                + len(self._rules.instances)),
                    "timeout_s": self._timeout,
                    "failopen": self._failopen}
