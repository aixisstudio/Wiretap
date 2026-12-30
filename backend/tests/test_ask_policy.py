"""Per-application Ask checks / Validation des décisions par application."""
import socket
import struct
from unittest.mock import Mock, call

import psutil
import pytest

from detection import askmode, askpolicy


def packet(port):
    return (b"\x45" + bytes(8) + b"\x11" + bytes(2)
            + socket.inet_aton("192.0.2.1") + socket.inet_aton("192.0.2.2")
            + struct.pack("!HHHH", port, 443, 8, 0))


def test_deadline_and_retry():
    prompts = []
    m = askmode.AskMode(prompts.append, resolve=lambda *_: ("1:/bin/a", (1, 2)))
    m._nfq = Mock()
    m._handle(1, packet(3000))
    m._handle(2, packet(3000))
    m._handle(3, packet(3001))
    first, second = [d["request_id"] for d in prompts]
    assert not m.decide("192.0.2.2", 443, "UDP", True)
    assert m.decide("192.0.2.2", 443, "UDP", True, remember=False, request_id=first)
    assert not m.decide("192.0.2.2", 443, "UDP", True, request_id=first)
    m._pending[second].deadline = 0
    m._expire()
    assert m._nfq.verdict.call_args_list == [call(1, True), call(2, True), call(3, False)]
    assert m.status()["pending"] == m.status()["decided"] == 0


def test_unknown_doesnt_inherit():
    prompts = []
    m = askmode.AskMode(prompts.append, resolve=lambda *_: ("", None))
    m._nfq = Mock()
    m._handle(1, packet(3000))
    assert m.decide("192.0.2.2", 443, "UDP", True, life="permanent")
    m._handle(2, packet(3001))
    assert len(prompts) == 2 and not m.status()["decided"]


def test_lifetimes_and_scope(tmp_path, monkeypatch):
    path = tmp_path / "policy"
    m = askpolicy.Rules(path)
    app = "1000:/opt/test/app"
    key = (app, "192.0.2.2", 443, "TCP")
    instance = (99, 123.0)
    m.set(key, True, "exit", instance)
    assert m.lookup(key, instance)
    assert m.lookup(key, (99, 124.0)) is None
    m.clear()
    m.set(key, False, "10m", None)
    assert m.lookup(key, instance) is False
    now = askpolicy.time.monotonic()
    with monkeypatch.context() as ctx:
        ctx.setattr(askpolicy.time, "monotonic", lambda: now + 601)
        assert m.lookup(key, instance) is None
    m.set((app, "*", 0, "*"), False, "permanent", None)
    m.set(key, True, "session", None)
    assert m.lookup(key, instance)
    m.clear()
    assert askpolicy.Rules(path).lookup(key, instance) is False
    for other in ("1001:/opt/test/app", "1000:/tmp/app"):
        assert m.lookup((other, *key[1:]), instance) is None
    m.boot = "test-boot"
    m.set(key, True, "boot", None)
    assert m.lookup(key, instance)
    assert askpolicy.Rules(path).lookup(key, instance) is False
    m.clear(durable=True)
    assert not path.exists()


def test_expired_permanent_cannot_mutate_policy(tmp_path):
    prompts = []
    path = tmp_path / "policy"
    m = askmode.AskMode(prompts.append, resolve=lambda *_: ("1000:/bin/a", (1, 1)),
                        policy_path=path)
    m._nfq = Mock()
    m._handle(1, packet(3000))
    token = prompts[0]["request_id"]
    m._pending[token].deadline = 0
    assert not m.decide("192.0.2.2", 443, "UDP", True, request_id=token, life="permanent")
    assert not path.exists()
    m._nfq.verdict.assert_called_once_with(1, False)


def test_pending_api_and_bulk_scope(monkeypatch):
    from fastapi.testclient import TestClient
    from api import main
    m = askmode.AskMode(lambda _: None, resolve=lambda *_: ("1000:/app", (1, 1)))
    m._nfq = Mock()
    monkeypatch.setattr(main, "ask_mode", m)
    client = TestClient(main.app)
    url = "/security/ask/pending"
    assert client.get(url).status_code == 401
    client.headers["X-Wiretap-Token"] = main.get_token()
    for i in range(4):
        m._handle(i, packet(3000+i))
    response = client.get(url)
    assert response.headers["cache-control"] == "no-store"
    items = response.json()["pending"]
    assert len(items) == 4 and items[0]["remaining_ms"] > 0
    m._pending[items[3]["request_id"]].deadline = 0
    assert len(client.get(url).json()["pending"]) == 3
    verdict = "/security/ask/verdict"
    assert client.post(verdict, json=dict(items[0], allow=True, once=True)).json()["ok"]
    assert len(client.get(url).json()["pending"]) == 2
    assert client.post(verdict, json=dict(items[1], allow=False)).json()["ok"]
    assert not client.get(url).json()["pending"]
    assert m._nfq.verdict.call_args_list == [call(0, True), call(1, False), call(2, False)]


def test_pending_bulk_respects_application():
    m = askmode.AskMode(lambda _: None, resolve=lambda _, port, *args: (str(port), (1, 1)))
    m._nfq = Mock()
    m._handle(1, packet(3000))
    m._handle(2, packet(3001))
    first, second = m.pending()
    assert m.decide("192.0.2.2", 443, "UDP", True, request_id=first["request_id"],
                    all_destinations=True)
    assert [row["request_id"] for row in m.pending()] == [second["request_id"]]


def test_scan_only_received_batch(monkeypatch):
    scan = Mock(return_value=[])
    monkeypatch.setattr(askpolicy.psutil, "net_connections", scan)
    for count in (1, 2):
        batch = askpolicy.SocketBatch()
        for port in range(32):
            assert batch("192.0.2.1", port, "192.0.2.2", 443, "TCP") == ("", None)
        assert scan.call_count == count


def test_ambiguous_socket_never_matches(monkeypatch):
    c = Mock(pid=1)
    c.laddr.ip = "192.0.2.1"
    c.laddr.port = 4000
    c.raddr = None
    monkeypatch.setattr(askpolicy.psutil, "net_connections", lambda **kw: [c, c])
    assert askpolicy.SocketBatch()("192.0.2.1", 4000, "192.0.2.2", 53, "UDP") == ("", None)


def test_prune_real_exit_and_pid_reuse():
    import subprocess
    import sys

    m = askmode.AskMode(lambda _: None)
    key = ("1000@a.b.c:/bin/editor", "192.0.2.2", 443, "TCP")
    rules = m._rules
    with subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"],
                          stdin=subprocess.PIPE) as child:
        instance = child.pid, psutil.Process(child.pid).create_time()
        rules.set(key, True, "exit", instance)
        rules.set(key, False, "exit", (child.pid, instance[1] - 1))
        m._prune_rules()
        row, = rules.inspect()
        assert row["allow"] and row["pid"] == child.pid
        child.communicate(timeout=10)
    m._prune_rules()
    assert not rules.inspect() and not rules.revoke(row["id"])


def test_prune_inaccessible_and_timed(monkeypatch):
    from detection import askpolicy
    m = askmode.AskMode(lambda _: None)
    key = ("1000@a.b.c:/bin/editor", "192.0.2.2", 443, "TCP")
    rules = m._rules
    rules.set(key, False, "exit", (4, 5))
    rules.set(key, True, "10m", None)
    rules.inspect()
    def inaccessible(pid):
        raise psutil.AccessDenied(pid)
    monkeypatch.setattr(askpolicy.psutil, "Process", inaccessible)
    rules.entries[key] = (True, "", 1)
    monkeypatch.setattr(askpolicy.time, "monotonic", lambda: 10)
    m._prune_rules()
    assert rules.instances and not rules.entries
    assert (key, None) not in rules.ids


def test_failed_replacement_preserves_revocation(monkeypatch, tmp_path):
    rules = askpolicy.Rules()
    key = ("1000@a.b.c:/bin/editor", "192.0.2.2", 443, "TCP")
    rules.path = tmp_path / "policy.json"
    rules.set(key, False, "permanent", None)
    token = rules.inspect()[0]["id"]
    with monkeypatch.context() as patch:
        def fail():
            raise OSError("disk full")
        patch.setattr(rules, "save", fail)
        with pytest.raises(OSError):
            rules.set(key, True, "session", None)
    assert rules.lookup(key, None) is False
    assert rules.revoke(token)
    assert rules.lookup(key, None) is None
