import ipaddress
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Optional

from lanmon.core.event_bus import EventBus
from lanmon.security.audit_log import AuditLogger
from lanmon.traffic.analyzer import TrafficAnalyzer

try:
    from scapy.all import sniff as scapy_sniff
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.l2 import ARP, Ether
except ImportError:  # pragma: no cover
    scapy_sniff = None
    DNS = DNSQR = ICMP = IP = TCP = UDP = ARP = Ether = None


_WELL_KNOWN_TCP_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "SMB",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTP",
    587: "SMTP",
    631: "IPP",
    993: "IMAP",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP",
    8443: "HTTPS",
}

_WELL_KNOWN_UDP_PORTS: dict[int, str] = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    137: "NetBIOS",
    138: "NetBIOS",
    161: "SNMP",
    443: "QUIC",
    1900: "SSDP",
    5353: "mDNS",
}


@dataclass
class TrafficStats:
    """Estadísticas direccionales y de protocolo acumuladas por dirección IP."""
    rx_bytes: int = 0
    tx_bytes: int = 0
    rx_packets: int = 0
    tx_packets: int = 0
    protocols: dict[str, int] = field(default_factory=dict)
    peers: dict[str, int] = field(default_factory=dict)
    last_ttl: Optional[int] = None

    @property
    def bytes_count(self) -> int:
        return self.rx_bytes + self.tx_bytes

    @property
    def packet_count(self) -> int:
        return self.rx_packets + self.tx_packets

    def copy(self) -> "TrafficStats":
        return TrafficStats(
            rx_bytes=self.rx_bytes,
            tx_bytes=self.tx_bytes,
            rx_packets=self.rx_packets,
            tx_packets=self.tx_packets,
            protocols=dict(self.protocols),
            peers=dict(self.peers),
            last_ttl=self.last_ttl,
        )


def _is_broadcast_or_multicast(dst_ip: str, dst_mac: Optional[str] = None) -> bool:
    if dst_mac and dst_mac.lower() == "ff:ff:ff:ff:ff:ff":
        return True
    try:
        addr = ipaddress.ip_address(dst_ip)
        if addr.is_multicast or dst_ip == "255.255.255.255":
            return True
        if dst_ip.endswith(".255"):
            return True
    except ValueError:
        return False
    return False


def _is_connection_attempt(packet: Any, src_port: Optional[int], dst_port: Optional[int]) -> bool:
    """Determina si el paquete inicia una conexión (evita falsos port_scan en respuestas).

    Para TCP exige bandera SYN sin ACK (descarta SYN+ACK, ACK, RST y tráfico de retorno
    hacia puertos efímeros). Para UDP descarta respuestas desde puertos de servicio
    conocidos hacia puertos efímeros locales (>= 1024).
    """
    if TCP is not None and packet.haslayer(TCP):
        flags = getattr(packet[TCP], "flags", None)
        if flags is None:
            return False
        flags_int = int(flags)
        has_syn = bool(flags_int & 0x02)
        has_ack = bool(flags_int & 0x10)
        return has_syn and not has_ack

    if UDP is not None and packet.haslayer(UDP):
        if src_port in _WELL_KNOWN_UDP_PORTS and dst_port is not None and dst_port >= 1024:
            return False
        return dst_port is not None

    return False


def classify_packet_protocol(packet: Any) -> tuple[str, Optional[int], Optional[int]]:
    """Clasifica el protocolo L4/L7 de un paquete de forma segura.

    Returns:
        Tupla (protocol_name, src_port, dst_port).
    """
    if TCP is not None and packet.haslayer(TCP):
        tcp = packet[TCP]
        sport = int(tcp.sport) if tcp.sport is not None else None
        dport = int(tcp.dport) if tcp.dport is not None else None
        for port in (dport, sport):
            if port in _WELL_KNOWN_TCP_PORTS:
                return _WELL_KNOWN_TCP_PORTS[port], sport, dport
        return "TCP-Other", sport, dport

    if UDP is not None and packet.haslayer(UDP):
        udp = packet[UDP]
        sport = int(udp.sport) if udp.sport is not None else None
        dport = int(udp.dport) if udp.dport is not None else None
        for port in (dport, sport):
            if port in _WELL_KNOWN_UDP_PORTS:
                return _WELL_KNOWN_UDP_PORTS[port], sport, dport
        return "UDP-Other", sport, dport

    if ICMP is not None and packet.haslayer(ICMP):
        return "ICMP", None, None

    return "Other", None, None


class Sniffer:
    """Capturador pasivo de paquetes con DPI ligero y análisis de patrones."""

    def __init__(
        self,
        interface: Optional[str] = None,
        audit_logger: Optional[AuditLogger] = None,
        analyzer: Optional[TrafficAnalyzer] = None,
        event_bus: Optional[EventBus] = None,
        monitored_subnets: Optional[list[str]] = None,
    ):
        self.interface = interface
        self._audit_logger = audit_logger
        self._analyzer = analyzer
        self._event_bus = event_bus
        self._monitored_networks = [
            ipaddress.ip_network(sub, strict=False)
            for sub in (monitored_subnets or [])
        ]

        self._lock = threading.Lock()
        self._stats: dict[str, TrafficStats] = defaultdict(TrafficStats)
        self._dns_queries: list[dict[str, Any]] = []
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _is_monitored_ip(self, ip: str) -> bool:
        if not self._monitored_networks:
            return True
        try:
            addr = ipaddress.ip_address(ip)
            return any(addr in net for net in self._monitored_networks)
        except ValueError:
            return False

    def _log_malformed(self, reason: str) -> None:
        if self._audit_logger is not None:
            self._audit_logger.log("malformed_packet_discarded", reason=reason)

    def _process_packet(self, packet: Any) -> None:
        """Callback por cada paquete capturado. Protegido contra paquetes malformados."""
        now = time.time()

        # 1. Inspección opcional de capa ARP (spoofing / conflictos)
        try:
            if ARP is not None and packet.haslayer(ARP):
                arp_layer = packet[ARP]
                psrc = getattr(arp_layer, "psrc", None)
                hwsrc = getattr(arp_layer, "hwsrc", None)
                if psrc and hwsrc and self._analyzer is not None:
                    self._analyzer.observe_arp(str(psrc), str(hwsrc), timestamp=now)
                if IP is None or not packet.haslayer(IP):
                    return
        except (IndexError, AttributeError, TypeError, ValueError) as exc:
            self._log_malformed(f"arp_parse_error: {exc}")
            return

        # 2. Capa IP obligatoria para métricas de tráfico
        try:
            if IP is None or not packet.haslayer(IP):
                self._log_malformed("missing_ip_layer")
                return
            ip_layer = packet[IP]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
            ipaddress.ip_address(src_ip)
            ipaddress.ip_address(dst_ip)
            raw_len = ip_layer.len if getattr(ip_layer, "len", None) is not None else len(packet)
            pkt_len = int(raw_len)
            if pkt_len < 0:
                raise ValueError("negative packet length")
            ttl = int(ip_layer.ttl) if getattr(ip_layer, "ttl", None) is not None else None
        except (IndexError, AttributeError, TypeError, ValueError) as exc:
            self._log_malformed(f"ip_parse_error: {exc}")
            return

        # 3. Capa L4 / Protocolo y detección de intento de conexión
        try:
            protocol, src_port, dst_port = classify_packet_protocol(packet)
            conn_attempt = _is_connection_attempt(packet, src_port, dst_port)
        except (IndexError, AttributeError, TypeError, ValueError) as exc:
            self._log_malformed(f"l4_parse_error: {exc}")
            protocol, dst_port, conn_attempt = "Other", None, False

        # 4. Capa L2 destino (para detectar broadcast)
        dst_mac: Optional[str] = None
        try:
            if Ether is not None and packet.haslayer(Ether):
                dst_mac = str(packet[Ether].dst)
        except (IndexError, AttributeError, TypeError):
            dst_mac = None

        # 5. Extracción segura de consultas DNS (para análisis de dominios)
        dns_domain: Optional[str] = None
        dns_qtype: Optional[str] = None
        try:
            if DNS is not None and DNSQR is not None and packet.haslayer(DNS):
                dns_layer = packet[DNS]
                if getattr(dns_layer, "qr", 1) == 0 and dns_layer.haslayer(DNSQR):
                    qname = dns_layer[DNSQR].qname
                    if isinstance(qname, bytes):
                        dns_domain = qname.decode("utf-8", errors="ignore").rstrip(".")
                    elif qname is not None:
                        dns_domain = str(qname).rstrip(".")
                    dns_qtype = str(getattr(dns_layer[DNSQR], "qtype", "A"))
        except (IndexError, AttributeError, TypeError, ValueError) as exc:
            self._log_malformed(f"dns_parse_error: {exc}")

        # 6. Actualizar estadísticas protegidas por Lock
        track_src = self._is_monitored_ip(src_ip)
        track_dst = self._is_monitored_ip(dst_ip)

        with self._lock:
            if track_src:
                s = self._stats[src_ip]
                s.tx_bytes += pkt_len
                s.tx_packets += 1
                s.protocols[protocol] = s.protocols.get(protocol, 0) + pkt_len
                s.peers[dst_ip] = s.peers.get(dst_ip, 0) + pkt_len
                if ttl is not None:
                    s.last_ttl = ttl

            if track_dst:
                d = self._stats[dst_ip]
                d.rx_bytes += pkt_len
                d.rx_packets += 1
                d.protocols[protocol] = d.protocols.get(protocol, 0) + pkt_len
                d.peers[src_ip] = d.peers.get(src_ip, 0) + pkt_len

            if dns_domain and track_src:
                self._dns_queries.append(
                    {
                        "src_ip": src_ip,
                        "domain": dns_domain,
                        "query_type": dns_qtype,
                        "timestamp": now,
                    }
                )

        # 7. Notificar al analizador de patrones en tiempo real
        if self._analyzer is not None:
            is_bcast = _is_broadcast_or_multicast(dst_ip, dst_mac)
            self._analyzer.observe_packet(
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=protocol,
                is_broadcast=is_bcast,
                timestamp=now,
                is_connection_attempt=conn_attempt,
            )

    def get_stats(self, reset: bool = False) -> dict[str, TrafficStats]:
        """Devuelve una copia segura de las estadísticas por IP."""
        with self._lock:
            snapshot = {ip: stat.copy() for ip, stat in self._stats.items()}
            if reset:
                self._stats.clear()
            return snapshot

    def get_dns_queries(self, reset: bool = False) -> list[dict[str, Any]]:
        """Devuelve las consultas DNS capturadas."""
        with self._lock:
            queries = list(self._dns_queries)
            if reset:
                self._dns_queries.clear()
            return queries

    def _run_sniff(self) -> None:
        if scapy_sniff is None:  # pragma: no cover
            return
        try:
            sniff_kwargs: dict[str, Any] = {
                "prn": self._process_packet,
                "store": False,
                "stop_filter": lambda _: self._stop_event.is_set(),
            }
            if self.interface:
                sniff_kwargs["iface"] = self.interface
            scapy_sniff(**sniff_kwargs)
        except Exception as exc:
            if self._audit_logger is not None:
                self._audit_logger.log("sniffer_error", error=str(exc), interface=self.interface)
            if self._event_bus is not None:
                self._event_bus.publish("sniffer.error", {"error": str(exc)})

    def start(self) -> None:
        """Inicia la captura pasiva en un hilo daemon separado."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_sniff,
            name="lanmon-sniffer",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        """Detiene limpiamente el hilo de captura."""
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None
