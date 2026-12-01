from lanmon.core.event_bus import EventBus
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.sniffer import TrafficStats


def test_detects_port_scan():
    bus = EventBus()
    published = []
    bus.subscribe("anomaly.detected", published.append)

    analyzer = TrafficAnalyzer(event_bus=bus, port_scan_threshold=10, scan_window_seconds=30.0)
    for port in range(1000, 1012):
        analyzer.observe_packet(
            src_ip="192.168.1.50",
            dst_ip="192.168.1.10",
            dst_port=port,
            protocol="TCP-Other",
            timestamp=1000.0 + (port - 1000) * 0.1,
        )

    alerts = analyzer.get_recent_alerts()
    assert any(a.alert_type == "port_scan" and a.source_ip == "192.168.1.50" for a in alerts)
    assert len(published) >= 1


def test_detects_arp_spoofing():
    analyzer = TrafficAnalyzer()
    assert analyzer.observe_arp("192.168.1.1", "00:aa:bb:cc:dd:01", timestamp=100.0) is None
    alert = analyzer.observe_arp("192.168.1.1", "00:aa:bb:cc:dd:99", timestamp=101.0)
    assert alert is not None
    assert alert.alert_type == "arp_spoofing"
    assert alert.severity == "critical"


def test_detects_broadcast_storm():
    analyzer = TrafficAnalyzer(broadcast_storm_threshold=50, storm_window_seconds=5.0)
    for i in range(55):
        analyzer.observe_packet(
            src_ip="192.168.1.77",
            dst_ip="255.255.255.255",
            dst_port=1900,
            protocol="SSDP",
            is_broadcast=True,
            timestamp=200.0 + i * 0.01,
        )

    alerts = analyzer.get_recent_alerts()
    assert any(a.alert_type == "broadcast_storm" for a in alerts)


def test_detects_traffic_spike_against_baseline():
    analyzer = TrafficAnalyzer(
        spike_multiplier=3.0,
        min_spike_bytes=50_000,
        min_baseline_samples=3,
    )
    normal_stat = TrafficStats(rx_bytes=5_000, tx_bytes=5_000, rx_packets=10, tx_packets=10)
    for i in range(3):
        assert analyzer.evaluate_interval({"192.168.1.20": normal_stat}, timestamp=10.0 * (i + 1)) == []

    spike_stat = TrafficStats(rx_bytes=120_000, tx_bytes=10_000, rx_packets=100, tx_packets=20)
    alerts = analyzer.evaluate_interval({"192.168.1.20": spike_stat}, timestamp=40.0)
    assert len(alerts) == 1
    assert alerts[0].alert_type == "traffic_spike"


def test_detects_periodic_beaconing():
    analyzer = TrafficAnalyzer(beaconing_min_events=6, beaconing_max_cv=0.1)
    for i in range(6):
        analyzer.observe_packet(
            src_ip="192.168.1.90",
            dst_ip="203.0.113.5",
            dst_port=443,
            protocol="HTTPS",
            timestamp=1000.0 + i * 10.0,
        )

    alerts = analyzer.get_recent_alerts()
    assert any(a.alert_type == "beaconing" and a.source_ip == "192.168.1.90" for a in alerts)


def test_summarize_patterns_generates_intelligible_labels():
    analyzer = TrafficAnalyzer()
    stats = {
        "192.168.1.10": TrafficStats(
            rx_bytes=200_000,
            tx_bytes=10_000,
            rx_packets=150,
            tx_packets=30,
            protocols={"HTTPS": 210_000},
            peers={"93.184.216.34": 210_000},
        ),
        "192.168.1.20": TrafficStats(
            rx_bytes=2_000,
            tx_bytes=50_000,
            rx_packets=10,
            tx_packets=40,
            protocols={"SSH": 52_000},
            peers={"192.168.1.10": 52_000},
        ),
    }

    summary = analyzer.summarize_patterns(stats, timestamp=500.0)
    assert summary.behavior_by_ip["192.168.1.10"] == "Heavy Download / Streaming"
    assert summary.behavior_by_ip["192.168.1.20"] == "Remote Admin (SSH)"
    assert summary.protocol_breakdown["HTTPS"] == 210_000
    assert len(summary.active_conversations) == 2
