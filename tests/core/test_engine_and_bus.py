from scapy.layers.inet import IP, TCP

from lanmon.cli.display import render
from lanmon.core.engine import LanMonitorEngine
from lanmon.core.event_bus import EventBus
from lanmon.discovery.scanner import Device, Scanner
from lanmon.security.audit_log import AuditLogger
from lanmon.storage.db import Database
from lanmon.tracker.tracker import Tracker
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.sniffer import Sniffer


def test_event_bus_pub_sub_wildcard_and_error_isolation():
    bus = EventBus(max_history=5)
    all_msgs = []
    specific_msgs = []

    def bad_handler(msg):
        raise RuntimeError("boom in UI")

    bus.subscribe("*", bad_handler)
    unsub = bus.subscribe("*", all_msgs.append)
    bus.subscribe("device.joined", specific_msgs.append)

    bus.publish("device.joined", {"ip": "192.168.1.5"}, timestamp=100.0)
    assert len(all_msgs) == 1
    assert len(specific_msgs) == 1
    assert len(bus.recent(topic="device.joined")) == 1

    unsub()
    bus.publish("device.left", {"ip": "192.168.1.5"}, timestamp=101.0)
    assert len(all_msgs) == 1


def test_engine_run_once_end_to_end(tmp_path):
    class FakeScanner(Scanner):
        def scan(self):
            return [
                Device(
                    ip="192.168.1.10",
                    mac="aa:bb:cc:dd:ee:ff",
                    hostname="workstation",
                    vendor="Dell",
                    device_type="Workstation/PC",
                    os_guess="Windows",
                )
            ]

    db = Database(":memory:", key="engine-test-key")
    bus = EventBus()
    audit = AuditLogger(str(tmp_path / "audit.log"))
    tracker = Tracker(db, event_bus=bus)
    analyzer = TrafficAnalyzer(event_bus=bus, port_scan_threshold=5)
    sniffer = Sniffer(interface="lo", audit_logger=audit, analyzer=analyzer, event_bus=bus)

    engine = LanMonitorEngine(
        scanner=FakeScanner(),
        tracker=tracker,
        sniffer=sniffer,
        analyzer=analyzer,
        db=db,
        audit_logger=audit,
        event_bus=bus,
    )

    # Simular tráfico y escaneo de puertos antes de run_once
    for port in range(8000, 8006):
        sniffer._process_packet(
            IP(src="192.168.1.10", dst="192.168.1.1", len=120) / TCP(dport=port)
        )

    snapshot = engine.run_once(now=2000.0)

    assert len(snapshot.devices) == 1
    assert len(snapshot.events) == 1
    assert snapshot.events[0].event_type == "joined"
    assert snapshot.traffic["192.168.1.10"].tx_bytes == 720
    assert len(snapshot.alerts) == 1
    assert len(db.get_anomalies()) == 1
    assert len(db.get_top_talkers()) >= 1

    rendered = render(
        devices=snapshot.devices,
        traffic=snapshot.traffic,
        recent_events=snapshot.events,
        alerts=snapshot.alerts,
        summary=snapshot.summary,
    )
    assert "192.168.1.10" in rendered
    assert "workstation" in rendered
    assert "port_scan" in rendered

    db.close()


def test_engine_survives_scanner_failure(tmp_path):
    class BrokenScanner(Scanner):
        def scan(self):
            raise RuntimeError("interface down")

    db = Database(":memory:", key="engine-test-key")
    bus = EventBus()
    errors = []
    bus.subscribe("scan.error", errors.append)
    audit = AuditLogger(str(tmp_path / "audit.log"))

    engine = LanMonitorEngine(
        scanner=BrokenScanner(),
        tracker=Tracker(db, event_bus=bus),
        sniffer=Sniffer(interface="lo"),
        analyzer=TrafficAnalyzer(event_bus=bus),
        db=db,
        audit_logger=audit,
        event_bus=bus,
    )

    snapshot = engine.run_once(now=3000.0)
    assert snapshot.devices == []
    assert len(errors) == 1
    db.close()
