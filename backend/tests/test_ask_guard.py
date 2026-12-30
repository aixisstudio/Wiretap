import os
from unittest.mock import Mock

import pytest

from detection import askmode, askpolicy


@pytest.mark.parametrize("name", ["pasta.avx2", "passt", "python3.15", "java", "bash", "node"])
def test_shared(name):
    m = askmode.AskMode(lambda _: None, resolve=askpolicy.owner)
    key = ("1000@a.b.c:/bin/" + name, "192.0.2.2", 443, "TCP")
    m._pending["a"] = askmode.Pending(key, (1, 2), ("192.0.2.1", 42), float(10**12), [123])
    assert m.pending()[0]["once_only"]
    with pytest.raises(ValueError):
        m.decide(*key[1:], True, request_id="a", life="permanent")
    assert m.decide(*key[1:], False, request_id="a", remember=False)
    assert not m.status()["decided"]


def test_replacement(monkeypatch):
    process = Mock(pid=1)
    process.uids.return_value.effective = 1000
    state = Mock(st_dev=123, st_ino=5, st_ctime_ns=6)
    with monkeypatch.context() as ctx:
        ctx.setattr(askpolicy.os, "readlink", lambda _: "/opt/test")
        ctx.setattr(askpolicy.os, "stat", lambda _: state)
        before = askpolicy.executable(process)[0]
        state.st_ino = 8
        after = askpolicy.executable(process)[0]
    assert before and after and before != after
    assert after != "1000:/opt/test"


def test_whitelist_is_separate(monkeypatch):
    from api import main
    mode = Mock()
    mode.start.return_value = True, ""
    monkeypatch.setattr(main, "ask_mode", mode)
    monkeypatch.setattr(main, "_whitelisted_ips", {"192.0.2.2"})
    monkeypatch.setattr(main.db, "get_setting", {"ask_enabled": True}.get)
    main._apply_ask_settings()
    assert mode.start.call_args.kwargs["exempt_ips"] == []


def test_revoke_and_stale(tmp_path, monkeypatch):
    from api import main
    from fastapi.testclient import TestClient
    m = askmode.AskMode(lambda _: None, policy_path=tmp_path / "policy")
    monkeypatch.setattr(main, "ask_mode", m)
    client = TestClient(main.app)
    url = "/security/ask/rules"
    assert client.get(url).status_code == 401
    client.headers["X-Wiretap-Token"] = main.get_token()
    assert client.get(url).json() == {"rules": []}
    key = ("1000@a.b.c:/bin/test", "192.0.2.2", 443, "TCP")
    m._rules.set(key, True, "permanent", None)
    old = client.get(url).json()["rules"][0]["id"]
    m._rules.set(key, False, "permanent", None)
    m._rules.set(key, True, "exit", (12, 123))
    current = client.get(url).json()["rules"]
    assert client.delete(url + "/" + old).status_code == 409
    assert client.delete(url + "/" + current[0]["id"]).status_code == 200
    assert not askpolicy.Rules(tmp_path / "policy").entries
    assert len(client.get(url).json()["rules"]) == 1
    assert client.delete(url + "/" + current[1]["id"]).status_code == 200
    assert not client.get(url).json()["rules"]


def test_timed_and_write_failure(tmp_path, monkeypatch):
    rules = askpolicy.Rules(tmp_path / "policy")
    key = ("1:/bin/test", "*", 0, "*")
    rules.set(key, True, "ttl_25", None)
    assert 1498 <= rules.inspect()[0]["seconds_left"] <= 1500
    with pytest.raises(ValueError):
        rules.set(key, True, "ttl_1441", None)
    rules.set(key, False, "permanent", None)
    token = rules.inspect()[0]["id"]
    monkeypatch.setattr(rules, "save", Mock(side_effect=OSError))
    with pytest.raises(OSError):
        rules.revoke(token)
    assert rules.lookup(key, None) is False


def test_overflow_deadline_and_send_errors(monkeypatch):
    m = askmode.AskMode(lambda _: None, resolve=lambda *_: ("", None))
    m._nfq = Mock()
    monkeypatch.setattr(askmode, "_MAX_PENDING", 1)
    raw = b"\x45" + bytes(8) + b"\x11" + bytes(10) + b"\x00\x01\x00\x35" + bytes(4)
    m._handle(1, raw)
    m._handle(2, raw)
    assert m.status()["overflow"] == 1
    m._nfq.verdict.assert_called_once_with(2, False)
    m._nfq.verdict.side_effect = OSError()
    next(iter(m._pending.values())).deadline = 0
    m._expire()
    assert m.status()["timed_out"] == m.status()["send_errors"] == 1
    assert m.status()["error"]


@pytest.mark.skipif(not os.path.exists("/proc/sys/kernel/random/boot_id"),
                    reason="Ownership journal reads Linux /proc entries")
def test_foreign_chain_refusal(monkeypatch, tmp_path):
    from detection import askhealth
    plan = list(askmode._rules([], False))
    m = askhealth.Ownership(tmp_path / "policy", plan)
    m.expected = {tool: ["owned"] for tool in m.tools}
    monkeypatch.setattr(askhealth, "inspect", lambda _: (["changed"], True))
    with pytest.raises(RuntimeError, match="changed"):
        m.remaining(plan, repair=True)


def test_disable_after_chain_change_does_not_repair(monkeypatch, tmp_path):
    import asyncio

    from api import main

    data = {"ask_enabled": True}
    monkeypatch.setattr(main.db, "get_setting", data.get)
    monkeypatch.setattr(main.db, "set_setting", data.__setitem__)
    mode = askmode.AskMode(lambda _: None)
    monkeypatch.setattr(main, "ask_mode", mode)
    mode._running = True
    guard = mode._guard = Mock()
    guard.path = tmp_path / "ask-hooks.json"
    guard.remaining.side_effect = RuntimeError("changed")
    body = main.SettingsBody(settings={"ask_enabled": False})
    result = asyncio.run(main.post_settings(body))
    assert not result["ok"] and result["ask"]["running"]
    assert not data["ask_enabled"]
    mode.check_hooks()
    assert guard.remaining.call_count == 1
    assert not mode.start()[0]
    guard.remaining.side_effect = None
    guard.remaining.return_value = []
    result = asyncio.run(main.post_settings(body))
    assert result["ok"] and not result["ask"]["running"]
