from lanmon.storage.db import Database


def test_extended_traffic_anomalies_and_dns_queries():
    db = Database(":memory:", key="extended-key")

    db.save_snapshot(
        [
            {
                "mac": "aa:bb:cc:dd:ee:01",
                "ip": "192.168.1.10",
                "hostname": "nas",
                "vendor": "Synology",
                "subnet": "192.168.1.0/24",
                "device_type": "Server/NAS",
                "os_guess": "Linux/Unix",
                "open_ports": (22, 445),
                "last_seen": 100.0,
            }
        ]
    )
    devices = db.get_last_known_devices(online_only=True)
    assert len(devices) == 1
    assert devices[0]["device_type"] == "Server/NAS"

    db.save_traffic_sample(
        ip="192.168.1.10",
        bytes_count=10_000,
        packet_count=50,
        timestamp=100.0,
        rx_bytes=2_000,
        tx_bytes=8_000,
        rx_packets=10,
        tx_packets=40,
        protocols={"SMB": 9_000, "SSH": 1_000},
    )
    talkers = db.get_top_talkers()
    assert talkers[0]["ip"] == "192.168.1.10"
    assert talkers[0]["total_tx_bytes"] == 8_000

    db.log_anomaly(
        alert_type="traffic_spike",
        severity="medium",
        source_ip="192.168.1.10",
        source_mac="aa:bb:cc:dd:ee:01",
        description="Spike detected",
        timestamp=105.0,
        metrics={"ratio": 5.2},
    )
    anomalies = db.get_anomalies()
    assert len(anomalies) == 1
    assert anomalies[0]["alert_type"] == "traffic_spike"

    db.log_dns_queries(
        [
            {"src_ip": "192.168.1.10", "domain": "example.org", "query_type": "1", "timestamp": 110.0},
            {"src_ip": "192.168.1.10", "domain": "example.org", "query_type": "1", "timestamp": 111.0},
            {"src_ip": "192.168.1.10", "domain": "1.1.168.192.in-addr.arpa", "query_type": "12", "timestamp": 112.0},
        ]
    )
    domains = db.get_top_domains(src_ip="192.168.1.10")
    assert len(domains) == 1
    assert domains[0]["domain"] == "example.org"
    assert domains[0]["hits"] == 2

    all_domains = db.get_top_domains(src_ip="192.168.1.10", include_reverse_dns=True)
    assert len(all_domains) == 2

    db.close()
