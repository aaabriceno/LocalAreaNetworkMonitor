import argparse
import os
import sys
import time
from typing import Optional

from lanmon.cli.display import render
from lanmon.core.engine import LanMonitorEngine
from lanmon.core.event_bus import EventBus
from lanmon.discovery.profiler import DeviceProfiler, discover_local_subnets
from lanmon.discovery.scanner import (
    ArpScanner,
    L3Scanner,
    MultiSubnetScanner,
    Scanner,
    validate_subnet,
)
from lanmon.security.audit_log import AuditLogger
from lanmon.security.privileges import can_capture_raw_packets
from lanmon.storage.db import Database
from lanmon.tracker.tracker import Tracker
from lanmon.traffic.analyzer import TrafficAnalyzer
from lanmon.traffic.sniffer import Sniffer


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lanmon",
        description="Monitor de red local y subredes con análisis de tráfico y patrones",
    )
    parser.add_argument(
        "--interface",
        "-i",
        default=None,
        help="Interfaz de red para captura pasiva (por defecto: primera interfaz activa)",
    )
    parser.add_argument(
        "--subnets",
        "-s",
        default=None,
        help="Subredes locales L2 separadas por coma (ej. 192.168.1.0/24). Si se omite, autodetecta.",
    )
    parser.add_argument(
        "--l3-subnets",
        default=None,
        help="Subredes enrutadas L3 separadas por coma (ej. 10.10.20.0/24)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=10.0,
        help="Intervalo entre ciclos de escaneo en segundos (default: 10.0)",
    )
    parser.add_argument(
        "--profile-ports",
        action="store_true",
        help="Realizar sondeo ligero de puertos comunes para fingerprinting de dispositivos",
    )
    parser.add_argument(
        "--db-path",
        default="lanmon.db",
        help="Ruta de la base de datos SQLCipher (default: lanmon.db)",
    )
    parser.add_argument(
        "--audit-log",
        default="audit.log",
        help="Ruta del registro de auditoría JSON-lines (default: audit.log)",
    )
    return parser


def _parse_subnets_arg(raw: Optional[str]) -> list[str]:
    if not raw:
        return []
    subnets = [item.strip() for item in raw.split(",") if item.strip()]
    for sub in subnets:
        if not validate_subnet(sub):
            raise ValueError(f"Subred inválida o rango no permitido: {sub}")
    return subnets


def build_engine(args: argparse.Namespace, db_key: str) -> LanMonitorEngine:
    """Construye e interconecta los módulos del motor a partir de la configuración."""
    local_ifaces = discover_local_subnets()
    l2_subnets = _parse_subnets_arg(args.subnets)
    if not l2_subnets:
        l2_subnets = [iface.subnet for iface in local_ifaces]
    if not l2_subnets:
        raise RuntimeError("No se detectaron subredes locales activas. Especifica --subnets.")

    l3_subnets = _parse_subnets_arg(args.l3_subnets)

    interface = args.interface or (local_ifaces[0].name if local_ifaces else None)
    profiler = DeviceProfiler()

    scanners: list[Scanner] = [
        ArpScanner(
            subnet=sub,
            iface=interface,
            profiler=profiler,
            profile_ports=args.profile_ports,
        )
        for sub in l2_subnets
    ]
    scanners.extend(
        L3Scanner(
            subnet=sub,
            profiler=profiler,
            profile_ports=args.profile_ports,
        )
        for sub in l3_subnets
    )

    scanner: Scanner = scanners[0] if len(scanners) == 1 else MultiSubnetScanner(scanners)
    event_bus = EventBus()
    audit_logger = AuditLogger(args.audit_log)
    db = Database(args.db_path, key=db_key)
    tracker = Tracker(db=db, event_bus=event_bus)
    analyzer = TrafficAnalyzer(event_bus=event_bus)
    sniffer = Sniffer(
        interface=interface,
        audit_logger=audit_logger,
        analyzer=analyzer,
        event_bus=event_bus,
        monitored_subnets=l2_subnets + l3_subnets,
    )

    return LanMonitorEngine(
        scanner=scanner,
        tracker=tracker,
        sniffer=sniffer,
        analyzer=analyzer,
        db=db,
        audit_logger=audit_logger,
        event_bus=event_bus,
    )


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not can_capture_raw_packets():
        print(
            "Error: Se requieren privilegios para sockets raw (ARP/sniffing). "
            "Ejecuta con sudo/Administrador o asigna CAP_NET_RAW al binario de Python.",
            file=sys.stderr,
        )
        return 1

    db_key = os.environ.get("LANMON_DB_KEY")
    if not db_key:
        print(
            "Error: Debes definir la variable de entorno LANMON_DB_KEY para cifrar la base de datos.",
            file=sys.stderr,
        )
        return 1

    try:
        engine = build_engine(args, db_key=db_key)
    except Exception as exc:
        print(f"Error de inicialización: {exc}", file=sys.stderr)
        return 1

    engine.start()
    recent_events = []
    try:
        while True:
            snapshot = engine.run_once()
            recent_events = (recent_events + snapshot.events)[-20:]
            output = render(
                devices=snapshot.devices,
                traffic=snapshot.traffic,
                recent_events=recent_events,
                alerts=snapshot.alerts,
                summary=snapshot.summary,
            )
            print("\033[2J\033[H" + output, flush=True)
            time.sleep(max(1.0, args.interval))
    except KeyboardInterrupt:
        print("\nDeteniendo monitor de red...", flush=True)
    finally:
        engine.stop()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
