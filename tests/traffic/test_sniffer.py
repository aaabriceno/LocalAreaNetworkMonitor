import json
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from lanmon.security.audit_log import AuditLogger
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.sniffer import Sniffer


def test_process_packet_accumulates_directional_stats_and_protocols():
    sniffer = Sniffer(interface="lo")
    packet = IP(src="192.168.1.10", dst="192.168.1.1", len=100, ttl=64) / TCP(sport=54321, dport=443)

    sniffer._process_packet(packet)

    stats = sniffer.get_stats()
    assert stats["192.168.1.10"].packet_count == 1
    assert stats["192.168.1.10"].bytes_count == 100
    assert stats["192.168.1.10"].tx_bytes == 100
    assert stats["192.168.1.10"].rx_bytes == 0
    assert stats["192.168.1.10"].protocols["HTTPS"] == 100
    assert stats["192.168.1.10"].last_ttl == 64

    assert stats["192.168.1.1"].rx_bytes == 100
    assert stats["192.168.1.1"].tx_bytes == 0


def test_malformed_packet_does_not_crash_and_logs_audit(tmp_path):
    audit_path = tmp_path / "audit.log"
    audit = AuditLogger(str(audit_path))
    sniffer = Sniffer(interface="lo", audit_logger=audit)

    packet = Ether()  # sin capa IP
    sniffer._process_packet(packet)

    assert sniffer.get_stats() == {}
    lines = audit_path.read_text().strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["event"] == "malformed_packet_discarded"


def test_dns_query_extraction_and_reset():
    sniffer = Sniffer(interface="lo", monitored_subnets=["192.168.1.0/24"])
    pkt = (
        IP(src="192.168.1.20", dst="8.8.8.8", len=72)
        / UDP(sport=44444, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="api.github.com"))
    )

    sniffer._process_packet(pkt)

    stats = sniffer.get_stats(reset=True)
    assert "192.168.1.20" in stats
    # 8.8.8.8 está fuera de monitored_subnets
    assert "8.8.8.8" not in stats
    assert sniffer.get_stats() == {}

    queries = sniffer.get_dns_queries(reset=True)
    assert len(queries) == 1
    assert queries[0]["domain"] == "api.github.com"
    assert sniffer.get_dns_queries() == []


def test_arp_packet_forwarded_to_analyzer():
    analyzer = TrafficAnalyzer()
    sniffer = Sniffer(interface="lo", analyzer=analyzer)

    sniffer._process_packet(Ether() / ARP(psrc="192.168.1.1", hwsrc="00:11:22:33:44:55"))
    sniffer._process_packet(Ether() / ARP(psrc="192.168.1.1", hwsrc="aa:bb:cc:dd:ee:ff"))

    alerts = analyzer.get_recent_alerts()
    assert len(alerts) == 1
    assert alerts[0].alert_type == "arp_spoofing"
    assert sniffer.get_stats() == {}


def test_return_traffic_does_not_trigger_false_port_scan():
    analyzer = TrafficAnalyzer(port_scan_threshold=10)
    sniffer = Sniffer(interface="lo", analyzer=analyzer)

    # Respuestas del router (SYN+ACK, ACK, RST) hacia 20 puertos efímeros locales
    for eph in range(40000, 40020):
        sniffer._process_packet(
            IP(src="192.168.1.1", dst="192.168.1.7") / TCP(sport=443, dport=eph, flags="SA")
        )
        sniffer._process_packet(
            IP(src="192.168.1.1", dst="192.168.1.7") / UDP(sport=53, dport=eph)
        )

    assert analyzer.get_recent_alerts() == []

    # En cambio, paquetes TCP SYN puros (sin ACK) sí detectan escaneo real
    for port in range(20, 35):
        sniffer._process_packet(
            IP(src="192.168.1.99", dst="192.168.1.7") / TCP(sport=55555, dport=port, flags="S")
        )

    alerts = analyzer.get_recent_alerts()
    assert len(alerts) == 1
    assert alerts[0].alert_type == "port_scan"
    assert alerts[0].source_ip == "192.168.1.99"
