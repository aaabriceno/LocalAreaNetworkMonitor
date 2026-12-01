import math
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Literal, Optional

from lanmon.core.event_bus import EventBus

AlertType = Literal["port_scan", "traffic_spike", "arp_spoofing", "broadcast_storm", "beaconing"]
Severity = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True)
class AnomalyAlert:
    """Alerta tipada generada por el motor de análisis de patrones y anomalías."""
    alert_type: AlertType
    severity: Severity
    source_ip: Optional[str]
    source_mac: Optional[str]
    description: str
    timestamp: float
    metrics: dict[str, Any] = field(default_factory=dict)


@dataclass
class TrafficPatternSummary:
    """Resumen comprensible del comportamiento actual de la red y sus dispositivos."""
    timestamp: float
    total_bytes: int
    total_packets: int
    rx_bytes: int
    tx_bytes: int
    protocol_breakdown: dict[str, int]
    top_talkers: list[dict[str, Any]]
    active_conversations: list[tuple[str, str, int]]
    behavior_by_ip: dict[str, str]


class TrafficAnalyzer:
    """Analiza patrones de red y detecta comportamientos anómalos en tiempo real."""

    def __init__(
        self,
        event_bus: Optional[EventBus] = None,
        scan_window_seconds: float = 30.0,
        port_scan_threshold: int = 15,
        host_scan_threshold: int = 12,
        storm_window_seconds: float = 10.0,
        broadcast_storm_threshold: int = 200,
        spike_multiplier: float = 4.0,
        min_spike_bytes: int = 512_000,
        min_baseline_samples: int = 3,
        beaconing_min_events: int = 6,
        beaconing_max_cv: float = 0.15,
        alert_cooldown_seconds: float = 60.0,
        suppress_scan_for_ips: Optional[set[str]] = None,
    ):
        self._event_bus = event_bus
        self._scan_window = scan_window_seconds
        self._port_scan_threshold = port_scan_threshold
        self._host_scan_threshold = host_scan_threshold
        self._storm_window = storm_window_seconds
        self._broadcast_storm_threshold = broadcast_storm_threshold
        self._spike_multiplier = spike_multiplier
        self._min_spike_bytes = min_spike_bytes
        self._min_baseline_samples = min_baseline_samples
        self._beaconing_min_events = beaconing_min_events
        self._beaconing_max_cv = beaconing_max_cv
        self._alert_cooldown = alert_cooldown_seconds
        self._suppress_scan_for_ips: set[str] = set(suppress_scan_for_ips or ())

        self._lock = threading.Lock()
        # src_ip -> deque[(timestamp, dst_ip, dst_port)]
        self._port_history: dict[str, deque[tuple[float, str, Optional[int]]]] = defaultdict(deque)
        # timestamps de paquetes broadcast/multicast
        self._broadcast_timestamps: deque[float] = deque()
        # ip -> mac conocida por ARP
        self._arp_table: dict[str, str] = {}
        # ip -> (count, ewma_bytes)
        self._baselines: dict[str, tuple[int, float]] = {}
        # (src_ip, dst_ip, dst_port) -> deque[timestamp]
        self._flow_timestamps: dict[tuple[str, str, Optional[int]], deque[float]] = defaultdict(
            lambda: deque(maxlen=20)
        )
        # (alert_type, source_key) -> last_alert_timestamp
        self._last_alert_ts: dict[tuple[str, str], float] = {}
        self._alerts: deque[AnomalyAlert] = deque(maxlen=500)
        self._pending_alerts: deque[AnomalyAlert] = deque(maxlen=500)

    def _should_emit(self, alert_type: str, source_key: str, now: float) -> bool:
        last = self._last_alert_ts.get((alert_type, source_key))
        if last is not None and (now - last) < self._alert_cooldown:
            return False
        self._last_alert_ts[(alert_type, source_key)] = now
        return True

    def _record_alert(self, alert: AnomalyAlert) -> AnomalyAlert:
        self._alerts.append(alert)
        self._pending_alerts.append(alert)
        if self._event_bus is not None:
            self._event_bus.publish("anomaly.detected", alert, timestamp=alert.timestamp)
        return alert

    def observe_arp(
        self,
        ip: str,
        mac: str,
        timestamp: Optional[float] = None,
    ) -> Optional[AnomalyAlert]:
        """Inspecciona asociaciones ARP para detectar conflictos o ARP spoofing."""
        if not ip or not mac:
            return None
        now = time.time() if timestamp is None else timestamp
        norm_mac = mac.lower()

        with self._lock:
            known_mac = self._arp_table.get(ip)
            if known_mac is None:
                self._arp_table[ip] = norm_mac
                return None

            if known_mac != norm_mac:
                if not self._should_emit("arp_spoofing", ip, now):
                    self._arp_table[ip] = norm_mac
                    return None
                alert = AnomalyAlert(
                    alert_type="arp_spoofing",
                    severity="critical",
                    source_ip=ip,
                    source_mac=norm_mac,
                    description=(
                        f"Posible ARP spoofing o conflicto en {ip}: "
                        f"MAC previa {known_mac} reemplazada por {norm_mac}"
                    ),
                    timestamp=now,
                    metrics={"previous_mac": known_mac, "new_mac": norm_mac},
                )
                self._arp_table[ip] = norm_mac
                return self._record_alert(alert)
        return None

    def observe_packet(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: Optional[int] = None,
        protocol: str = "Other",
        is_broadcast: bool = False,
        timestamp: Optional[float] = None,
        is_connection_attempt: bool = True,
    ) -> list[AnomalyAlert]:
        """Evalúa patrones en tiempo real por cada paquete IP observado."""
        now = time.time() if timestamp is None else timestamp
        generated: list[AnomalyAlert] = []

        with self._lock:
            # 1. Detección de tormenta Broadcast / Multicast
            if is_broadcast:
                self._broadcast_timestamps.append(now)
                cutoff = now - self._storm_window
                while self._broadcast_timestamps and self._broadcast_timestamps[0] < cutoff:
                    self._broadcast_timestamps.popleft()

                count = len(self._broadcast_timestamps)
                if count >= self._broadcast_storm_threshold and self._should_emit(
                    "broadcast_storm", src_ip, now
                ):
                    generated.append(
                        self._record_alert(
                            AnomalyAlert(
                                alert_type="broadcast_storm",
                                severity="medium",
                                source_ip=src_ip,
                                source_mac=None,
                                description=(
                                    f"Tormenta broadcast/multicast detectada: "
                                    f"{count} paquetes en {self._storm_window:.0f}s"
                                ),
                                timestamp=now,
                                metrics={"packet_count": count, "window_s": self._storm_window},
                            )
                        )
                    )

            # 2. Detección de Port Scanning (solo paquetes iniciadores de conexión)
            if (
                is_connection_attempt
                and src_ip not in self._suppress_scan_for_ips
                and (dst_port is not None or dst_ip)
            ):
                hist = self._port_history[src_ip]
                hist.append((now, dst_ip, dst_port))
                cutoff = now - self._scan_window
                while hist and hist[0][0] < cutoff:
                    hist.popleft()

                distinct_ports = {p for _, _, p in hist if p is not None}
                distinct_hosts = {d for _, d, _ in hist if d}

                if (
                    len(distinct_ports) >= self._port_scan_threshold
                    or len(distinct_hosts) >= self._host_scan_threshold
                ) and self._should_emit("port_scan", src_ip, now):
                    generated.append(
                        self._record_alert(
                            AnomalyAlert(
                                alert_type="port_scan",
                                severity="high",
                                source_ip=src_ip,
                                source_mac=self._arp_table.get(src_ip),
                                description=(
                                    f"Posible escaneo de red desde {src_ip}: "
                                    f"{len(distinct_ports)} puertos y {len(distinct_hosts)} destinos "
                                    f"en {self._scan_window:.0f}s"
                                ),
                                timestamp=now,
                                metrics={
                                    "distinct_ports": len(distinct_ports),
                                    "distinct_hosts": len(distinct_hosts),
                                    "window_s": self._scan_window,
                                },
                            )
                        )
                    )

            # 3. Detección de Beaconing (comunicación periódica tipo IoT/C2)
            if not is_broadcast and dst_ip:
                flow_key = (src_ip, dst_ip, dst_port)
                ts_list = self._flow_timestamps[flow_key]
                # Ignorar micro-ráfagas de un mismo segundo pertenecientes a la misma descarga
                if not ts_list or (now - ts_list[-1]) >= 0.8:
                    ts_list.append(now)

                if len(ts_list) >= self._beaconing_min_events:
                    intervals = [
                        ts_list[i] - ts_list[i - 1] for i in range(1, len(ts_list))
                    ]
                    mean_iv = sum(intervals) / len(intervals)
                    if mean_iv >= 1.0:
                        variance = sum((x - mean_iv) ** 2 for x in intervals) / len(intervals)
                        cv = math.sqrt(variance) / mean_iv
                        if cv <= self._beaconing_max_cv and self._should_emit(
                            "beaconing", f"{src_ip}->{dst_ip}:{dst_port}", now
                        ):
                            generated.append(
                                self._record_alert(
                                    AnomalyAlert(
                                        alert_type="beaconing",
                                        severity="low",
                                        source_ip=src_ip,
                                        source_mac=self._arp_table.get(src_ip),
                                        description=(
                                            f"Patrón periódico (beaconing) de {src_ip} hacia "
                                            f"{dst_ip}:{dst_port or '*'} cada ~{mean_iv:.1f}s"
                                        ),
                                        timestamp=now,
                                        metrics={
                                            "destination_ip": dst_ip,
                                            "destination_port": dst_port,
                                            "mean_interval_s": round(mean_iv, 2),
                                            "cv": round(cv, 4),
                                            "protocol": protocol,
                                        },
                                    )
                                )
                            )

        return generated

    def evaluate_interval(
        self,
        stats: dict[str, Any],
        timestamp: Optional[float] = None,
    ) -> list[AnomalyAlert]:
        """Compara el tráfico de una ventana contra la línea base (EWMA) por IP."""
        now = time.time() if timestamp is None else timestamp
        alerts: list[AnomalyAlert] = []

        with self._lock:
            for ip, stat in stats.items():
                total_bytes = getattr(stat, "bytes_count", 0)
                count, ewma = self._baselines.get(ip, (0, 0.0))

                if (
                    count >= self._min_baseline_samples
                    and ewma > 0
                    and total_bytes >= self._min_spike_bytes
                    and total_bytes >= ewma * self._spike_multiplier
                    and self._should_emit("traffic_spike", ip, now)
                ):
                    alerts.append(
                        self._record_alert(
                            AnomalyAlert(
                                alert_type="traffic_spike",
                                severity="medium",
                                source_ip=ip,
                                source_mac=self._arp_table.get(ip),
                                description=(
                                    f"Pico anómalo de tráfico en {ip}: "
                                    f"{total_bytes} B frente a línea base {ewma:.0f} B"
                                ),
                                timestamp=now,
                                metrics={
                                    "current_bytes": total_bytes,
                                    "baseline_bytes": round(ewma, 2),
                                    "ratio": round(total_bytes / ewma, 2),
                                },
                            )
                        )
                    )

                # Actualización EWMA (alpha = 0.3 para adaptarse gradualmente sin perder memoria)
                new_ewma = float(total_bytes) if count == 0 else (0.3 * total_bytes + 0.7 * ewma)
                self._baselines[ip] = (count + 1, new_ewma)

        return alerts

    def classify_device_behavior(self, ip: str, stat: Any) -> str:
        """Etiqueta de manera comprensible el patrón dominante de tráfico de una IP."""
        total = getattr(stat, "bytes_count", 0)
        rx = getattr(stat, "rx_bytes", 0)
        tx = getattr(stat, "tx_bytes", 0)
        protocols: dict[str, int] = getattr(stat, "protocols", {})

        if total == 0:
            return "Idle"

        # Revisar si esta IP disparó alerta reciente de escaneo o beaconing
        with self._lock:
            recent_alerts = [a for a in self._alerts if a.source_ip == ip]
        if any(a.alert_type == "port_scan" for a in recent_alerts[-10:]):
            return "Scanner Suspect"

        top_proto = max(protocols.items(), key=lambda kv: kv[1])[0] if protocols else "Other"
        if top_proto in {"SSH", "RDP"}:
            return f"Remote Admin ({top_proto})"
        if top_proto == "SMB":
            return "Local File Transfer (SMB)"
        if tx > rx * 2.5 and tx > 10_000:
            return "Heavy Upload"
        if rx > tx * 2.5 and rx > 50_000:
            return "Heavy Download / Streaming"
        if top_proto in {"HTTPS", "HTTP", "QUIC", "DNS"}:
            return f"Web / Interactive ({top_proto})"
        if any(a.alert_type == "beaconing" for a in recent_alerts[-10:]):
            return "Periodic Beaconing (IoT)"
        return f"Active ({top_proto})"

    def summarize_patterns(
        self,
        stats: dict[str, Any],
        timestamp: Optional[float] = None,
        top_n: int = 10,
    ) -> TrafficPatternSummary:
        """Construye un resumen global entendible de tráfico, protocolos y flujos."""
        now = time.time() if timestamp is None else timestamp
        total_bytes = 0
        total_packets = 0
        rx_total = 0
        tx_total = 0
        proto_agg: dict[str, int] = defaultdict(int)
        seen_pairs: dict[tuple[str, str], int] = {}
        behavior_by_ip: dict[str, str] = {}
        talkers: list[dict[str, Any]] = []

        for ip, stat in stats.items():
            b = getattr(stat, "bytes_count", 0)
            p = getattr(stat, "packet_count", 0)
            rx = getattr(stat, "rx_bytes", 0)
            tx = getattr(stat, "tx_bytes", 0)
            # Evitar doble conteo global si ambos extremos están en stats: sumamos Tx como volumen originado
            total_bytes += tx if tx > 0 else b
            total_packets += getattr(stat, "tx_packets", 0) if getattr(stat, "tx_packets", 0) > 0 else p
            rx_total += rx
            tx_total += tx

            for proto, pbytes in getattr(stat, "protocols", {}).items():
                proto_agg[proto] += pbytes

            for peer, peer_bytes in getattr(stat, "peers", {}).items():
                pair = (ip, peer) if ip <= peer else (peer, ip)
                seen_pairs[pair] = max(seen_pairs.get(pair, 0), peer_bytes)

            behavior = self.classify_device_behavior(ip, stat)
            behavior_by_ip[ip] = behavior
            talkers.append(
                {
                    "ip": ip,
                    "bytes_count": b,
                    "rx_bytes": rx,
                    "tx_bytes": tx,
                    "packet_count": p,
                    "behavior": behavior,
                }
            )

        conversations = [(a, b, vol) for (a, b), vol in seen_pairs.items()]
        talkers.sort(key=lambda item: item["bytes_count"], reverse=True)
        conversations.sort(key=lambda item: item[2], reverse=True)
        sorted_protos = dict(sorted(proto_agg.items(), key=lambda kv: kv[1], reverse=True))

        return TrafficPatternSummary(
            timestamp=now,
            total_bytes=total_bytes,
            total_packets=total_packets,
            rx_bytes=rx_total,
            tx_bytes=tx_total,
            protocol_breakdown=sorted_protos,
            top_talkers=talkers[:top_n],
            active_conversations=conversations[:top_n],
            behavior_by_ip=behavior_by_ip,
        )

    def get_recent_alerts(self, limit: int = 50) -> list[AnomalyAlert]:
        with self._lock:
            items = list(self._alerts)
        return items[-limit:] if limit > 0 else []

    def drain_pending_alerts(self) -> list[AnomalyAlert]:
        """Extrae alertas nuevas generadas desde la última persistencia."""
        with self._lock:
            items = list(self._pending_alerts)
            self._pending_alerts.clear()
            return items
