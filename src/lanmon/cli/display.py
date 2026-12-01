from datetime import datetime
from typing import Optional

from lanmon.discovery.scanner import Device
from lanmon.tracker.tracker import Event
from lanmon.traffic.analyzer import AnomalyAlert, TrafficPatternSummary
from lanmon.traffic.sniffer import TrafficStats


def _format_bytes(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def _format_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%H:%M:%S")


def _truncate(text: Optional[str], width: int) -> str:
    if not text:
        return "-"
    if len(text) <= width:
        return text
    return text[: max(1, width - 1)] + "…"


def render(
    devices: list[Device],
    traffic: dict[str, TrafficStats],
    recent_events: list[Event],
    alerts: Optional[list[AnomalyAlert]] = None,
    summary: Optional[TrafficPatternSummary] = None,
) -> str:
    """Renderiza el estado completo de red, tráfico y patrones en texto legible.

    Consumidor de solo lectura: nunca escribe directamente en storage.
    """
    lines: list[str] = []
    lines.append("=" * 108)
    lines.append(" LocalAreaNetworkMonitor — Estado de Red y Análisis de Patrones")
    lines.append("=" * 108)

    # 1. Tabla de dispositivos descubiertos y características
    lines.append(
        f"\n[Dispositivos Detectados: {len(devices)}]"
    )
    header = (
        f"{'IP':<15} {'MAC':<17} {'Hostname':<18} {'Fabricante':<16} "
        f"{'Tipo / SO':<20} {'Rx':>9} {'Tx':>9} {'Patrón':<22}"
    )
    lines.append(header)
    lines.append("-" * len(header))

    for dev in sorted(devices, key=lambda d: tuple(int(p) for p in d.ip.split(".")) if d.ip.count(".") == 3 and all(p.isdigit() for p in d.ip.split(".")) else (999,)):
        stat = traffic.get(dev.ip)
        rx_str = _format_bytes(stat.rx_bytes) if stat else "0 B"
        tx_str = _format_bytes(stat.tx_bytes) if stat else "0 B"
        type_os = _truncate(
            f"{dev.device_type or 'Unknown'}/{dev.os_guess or '?'}", 20
        )
        behavior = (
            summary.behavior_by_ip.get(dev.ip, "-")
            if summary is not None
            else "-"
        )
        lines.append(
            f"{dev.ip:<15} {dev.mac:<17} "
            f"{_truncate(dev.hostname, 18):<18} "
            f"{_truncate(dev.vendor, 16):<16} "
            f"{type_os:<20} {rx_str:>9} {tx_str:>9} {_truncate(behavior, 22):<22}"
        )

    # 2. Resumen de protocolos y patrones de tráfico
    if summary is not None:
        lines.append(
            f"\n[Tráfico de Ventana] Total: {_format_bytes(summary.total_bytes)} "
            f"({summary.total_packets} pkts) | Rx: {_format_bytes(summary.rx_bytes)} | "
            f"Tx: {_format_bytes(summary.tx_bytes)}"
        )
        if summary.protocol_breakdown:
            proto_parts = [
                f"{proto}: {_format_bytes(b)}"
                for proto, b in list(summary.protocol_breakdown.items())[:8]
            ]
            lines.append("  Protocolos: " + " | ".join(proto_parts))
        if summary.active_conversations:
            conv_parts = [
                f"{src} <-> {dst} ({_format_bytes(vol)})"
                for src, dst, vol in summary.active_conversations[:5]
            ]
            lines.append("  Flujos principales: " + " ; ".join(conv_parts))

    # 3. Eventos recientes de ciclo de vida
    lines.append(f"\n[Eventos Recientes ({len(recent_events)})]")
    if not recent_events:
        lines.append("  Sin eventos recientes.")
    else:
        for ev in recent_events[-8:]:
            extra = f" ({ev.details})" if ev.details else ""
            lines.append(
                f"  [{_format_ts(ev.timestamp)}] {ev.event_type.upper():<11} "
                f"{ev.ip:<15} {ev.mac}{extra}"
            )

    # 4. Alertas y anomalías detectadas
    alert_list = alerts or []
    lines.append(f"\n[Anomalías y Patrones Sospechosos ({len(alert_list)})]")
    if not alert_list:
        lines.append("  Sin anomalías detectadas.")
    else:
        for alert in alert_list[-8:]:
            lines.append(
                f"  [{_format_ts(alert.timestamp)}] [{alert.severity.upper()}] "
                f"{alert.alert_type}: {alert.description}"
            )

    lines.append("=" * 108)
    return "\n".join(lines)
