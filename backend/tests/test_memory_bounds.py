"""
Wiretap — memory-bounding regression tests (GHSA-cxcw-m6jp-fxqw).

EN: Per-source-IP tracking dicts must stay bounded — a spoofed-source-IP
    flood must not grow memory without limit. Covers _scan_events and
    _byte_baseline in detection/anomaly.py and _entropy_cooldown in
    api/main.py. Tables are pre-seeded near the cap so tests stay fast.
FR: Les dicts de suivi par IP source doivent rester bornés — un flood
    d'IPs usurpées ne doit pas faire gonfler la mémoire sans limite.
"""

import asyncio
import os
import time
from datetime import UTC, datetime

from capture.sniffer import Packet
from detection.anomaly import MAX_TRACKED_IPS, AnomalyDetector


def pkt_in(remote: str, port: int = 12345) -> Packet:
    """EN: Inbound packet from a (public) remote. / FR: Paquet entrant."""
    return Packet(
        src_ip=remote, dst_ip="192.168.1.10",
        src_port=port, dst_port=port, remote_port=port,
        protocol="TCP", size=200,
        timestamp=datetime.now(UTC).isoformat(), direction="in",
    )


def pkt_out(remote: str, size: int = 200) -> Packet:
    return Packet(
        src_ip="192.168.1.10", dst_ip=remote,
        src_port=50000, dst_port=443, remote_port=443,
        protocol="TCP", size=size,
        timestamp=datetime.now(UTC).isoformat(), direction="out",
    )


def test_scan_events_stay_bounded():
    det = AnomalyDetector()
    # EN: Pre-seed just under the cap, oldest entries first.
    for i in range(MAX_TRACKED_IPS - 5):
        det._scan_events[f"10.0.{i // 256}.{i % 256}"].append((time.time(), 1))
    for i in range(20):
        det.analyze_packet(pkt_in(f"9{ i // 256 }.9.9"), {})
    assert len(det._scan_events) <= MAX_TRACKED_IPS


def test_scan_events_evicts_oldest_first():
    det = AnomalyDetector()
    det._scan_events["oldest.example"].append((time.time(), 1))
    for i in range(MAX_TRACKED_IPS - 1):
        det._scan_events[f"10.1.{i // 256}.{i % 256}"].append((time.time(), 1))
    det.analyze_packet(pkt_in("77.77.77.77"), {})
    assert len(det._scan_events) <= MAX_TRACKED_IPS
    assert "oldest.example" not in det._scan_events  # EN: oldest evicted


def test_byte_baseline_stay_bounded():
    det = AnomalyDetector()
    for i in range(MAX_TRACKED_IPS - 5):
        det._byte_baseline[f"10.0.{i // 256}.{i % 256}"].append(100)
    for i in range(20):
        det.analyze_packet(pkt_out(f"8{ i // 256 }.8.8"), {})
    assert len(det._byte_baseline) <= MAX_TRACKED_IPS


def test_entropy_cooldown_stay_bounded():
    import api.main as m
    # EN: Seed just under the 4096 cap used for the sibling cooldown tables.
    base = time.monotonic()
    for i in range(4090):
        m._entropy_cooldown[f"10.2.{i // 256}.{i % 256}"] = base
    packets = []
    for i in range(20):
        p = pkt_in(f"66.66.{i // 256}.{i % 256}", port=8080)
        p.app_head = os.urandom(64)   # EN: high-entropy cleartext head
        packets.append(p)
    async def _run():
        m._process_batch(packets)
    asyncio.run(_run())
    assert len(m._entropy_cooldown) <= 4096
