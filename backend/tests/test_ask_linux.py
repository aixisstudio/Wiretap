"""Linux Ask regression tests / Tests de régression du mode interactif Linux."""

from detection import nfqueue as nf


def test_private_chains_and_lan(monkeypatch):
    from detection import askmode
    monkeypatch.setattr(askmode.os.path, "exists", lambda p: True)
    for lan in (True, False):
        cmds = list(askmode._rules(["203.0.113.1/32", "::2/128"], lan))
        assert [c[0] for c in cmds if "OUTPUT" in c] == ["iptables", "ip6tables"]
        assert all(c[-3:] == ["OUTPUT", "-j", "WIRETAP_ASK"] for c in cmds if "OUTPUT" in c)
        for tool, private, exempt in [("iptables", "10.0.0.0/8", "203.0.113.1/32"),
                                      ("ip6tables", "fc00::/7", "::2/128")]:
            rules = [c for c in cmds if c[0] == tool]
            assert any(private in c for c in rules) == (not lan)
            assert any(exempt in c for c in rules)
            assert any("lo" in c for c in rules)
            assert all("NEW" in c for c in rules if "NFQUEUE" in c)
            assert all("RETURN" not in c for c in rules[-3:])


def test_failed_second_hook_rolls_back(monkeypatch):
    import subprocess
    from unittest.mock import Mock

    from detection import askmode
    monkeypatch.setattr(askmode, "available", lambda: (True, ""))
    monkeypatch.setattr(askmode.os.path, "exists", lambda p: True)
    fake = Mock()
    monkeypatch.setattr(nf, "NfqSocket", lambda n: fake)
    calls = []

    def run(cmd, **kwargs):
        assert kwargs["check"]
        if cmd[0] == "ip6tables" and "-A" in cmd and "OUTPUT" in cmd:
            raise subprocess.CalledProcessError(1, cmd, stderr="test refused")
        calls.append(cmd)

    monkeypatch.setattr(subprocess, "run", run)
    am = askmode.AskMode(lambda _: None)
    assert not am.start()[0]
    assert "test refused" in am.status()["error"]
    assert not am.status()["running"] and am.status()["queue"] is None
    fake.close.assert_called_once()
    half = len(calls) // 2
    assert calls[half:] == [[{"-A": "-D", "-N": "-X"}.get(a, a) for a in c]
                           for c in reversed(calls[:half])]


def test_setting_saved_but_bind_failed(monkeypatch):
    import asyncio

    from api import main
    from detection import askmode
    data = {}
    monkeypatch.setattr(main.db, "get_setting", data.get)
    monkeypatch.setattr(main.db, "set_setting", data.__setitem__)
    monkeypatch.setattr(main, "ask_mode", askmode.AskMode(lambda _: None))
    monkeypatch.setattr(askmode, "available", lambda: (True, ""))
    def refuse(self):
        raise OSError("queue occupied")
    monkeypatch.setattr(nf.NfqSocket, "open", refuse)
    body = main.SettingsBody(settings={"ask_enabled": True})
    result = asyncio.run(main.post_settings(body))
    assert result["ok"] is False
    state = result["ask"]
    assert state["available"] and not state["running"] and data["ask_enabled"]
    assert "queue occupied" in state["error"]
    assert state["timeout_s"] == 15 and not state["failopen"]


def test_retry_disable_keeps_attached_queue_served(monkeypatch):
    import subprocess
    from unittest.mock import Mock

    from detection import askmode
    mode = askmode.AskMode(lambda _: None)
    mode._thread = Mock()
    mode._running = True
    listener = mode._nfq = Mock()
    mode._installed = list(askmode._rules([], False))
    calls = []

    def refuse(cmd, **kwargs):
        calls.append(cmd)
        raise subprocess.CalledProcessError(1, cmd)

    monkeypatch.setattr(subprocess, "run", refuse)
    mode.stop()
    assert len(calls) == 1 and "OUTPUT" in calls[0]
    assert mode.status()["running"] and mode.status()["error"]
    assert not mode.start()[0]
    listener.close.assert_not_called()
    monkeypatch.setattr(subprocess, "run", Mock())
    mode.stop()
    assert not mode.status()["running"] and not mode.status()["error"]
    listener.close.assert_called_once()
