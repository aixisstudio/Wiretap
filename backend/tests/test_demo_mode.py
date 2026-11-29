"""Demo mode must expose the attributes the API reads from a sniffer."""
from demo import DemoFeeder


def test_demo_feeder_has_iface_for_websocket_snapshot():
    feeder = DemoFeeder(lambda *a, **k: None)
    assert feeder.iface == "demo"
