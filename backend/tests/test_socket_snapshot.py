import socket
from types import SimpleNamespace
from unittest.mock import Mock

from capture import sniffer


def entry(kind, pid, port):
    return SimpleNamespace(type=kind, pid=pid, laddr=SimpleNamespace(port=port))


def test_one_snapshot_and_one_name_per_pid(monkeypatch):
    scan = Mock(return_value=[entry(socket.SOCK_STREAM, 22, 4000),
                              entry(socket.SOCK_DGRAM, 22, 4000),
                              entry(socket.SOCK_STREAM, 22, 4001),
                              entry(socket.SOCK_DGRAM, None, 4002)])
    proc = Mock()
    proc.return_value.name.return_value = "browser"
    monkeypatch.setattr(sniffer.psutil, "net_connections", scan)
    monkeypatch.setattr(sniffer.psutil, "Process", proc)
    table = sniffer.ConnectionTable()
    table._refresh()
    scan.assert_called_once_with(kind="inet")
    proc.assert_called_once_with(22)
    assert table.lookup(4000, "UDP") == (22, "browser")
    assert table.lookup(4001, "TCP") == (22, "browser")
    assert table.lookup(4002, "UDP") == (None, None)
    proc.return_value.name.return_value = "different"
    table._refresh()
    assert table.lookup(4000, "TCP") == (22, "different")
    scan.return_value = []
    table._refresh()
    assert table.lookup(4000, "UDP") == (None, None)


def test_partial_permission_failure(monkeypatch):
    def scan(kind):
        if kind != "udp":
            raise PermissionError
        return [entry(socket.SOCK_DGRAM, 42, 5000)]

    monkeypatch.setattr(sniffer.psutil, "net_connections", scan)
    monkeypatch.setattr(sniffer.psutil, "Process", Mock(side_effect=sniffer.psutil.AccessDenied(42)))
    table = sniffer.ConnectionTable()
    table._refresh()
    assert table.lookup(5000, "UDP") == (42, None)


def test_stop_wakes_scanner_without_duplicate_startup_scan(monkeypatch):
    table = sniffer.ConnectionTable(interval=60)
    refresh = Mock()
    monkeypatch.setattr(table, "_refresh", refresh)
    for count in (1, 2):
        table.start()
        worker = table._thread
        table.stop()
        worker.join(timeout=2)
        assert not worker.is_alive()
        assert refresh.call_count == count
