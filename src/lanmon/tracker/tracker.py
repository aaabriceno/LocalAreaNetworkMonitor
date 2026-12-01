import time
from dataclasses import dataclass
from typing import Literal, Optional

from lanmon.core.event_bus import EventBus
from lanmon.discovery.scanner import Device
from lanmon.storage.db import Database

EventType = Literal["joined", "left", "ip_changed", "ip_conflict"]


@dataclass(frozen=True)
class Event:
    """Evento del ciclo de vida o identidad detectado en la red."""
    event_type: EventType
    mac: str
    ip: str
    timestamp: float
    previous_ip: Optional[str] = None
    details: Optional[str] = None


class Tracker:
    """Compara snapshots de dispositivos contra la base de datos y emite eventos."""

    def __init__(
        self,
        db: Database,
        event_bus: Optional[EventBus] = None,
        offline_grace_scans: int = 1,
    ):
        if offline_grace_scans < 1:
            raise ValueError("offline_grace_scans debe ser >= 1")
        self._db = db
        self._event_bus = event_bus
        self._offline_grace_scans = offline_grace_scans
        self._missed_counts: dict[str, int] = {}

    def _emit(self, event: Event) -> None:
        self._db.log_event(
            event_type=event.event_type,
            mac=event.mac,
            ip=event.ip,
            timestamp=event.timestamp,
            previous_ip=event.previous_ip,
            details=event.details,
        )
        if self._event_bus is not None:
            topic = f"device.{event.event_type}"
            self._event_bus.publish(topic, event, timestamp=event.timestamp)

    def update(
        self,
        current_devices: list[Device],
        now: Optional[float] = None,
    ) -> list[Event]:
        """Procesa el snapshot actual, detecta cambios de estado y actualiza DB."""
        ts = time.time() if now is None else now
        previous_rows = self._db.get_last_known_devices(online_only=True)
        previous_by_mac = {row["mac"]: row for row in previous_rows}

        # Deduplicar por MAC conservando detección de conflicto si varias MAC reclaman misma IP
        current_by_mac: dict[str, Device] = {}
        macs_by_ip: dict[str, list[str]] = {}
        for dev in current_devices:
            current_by_mac[dev.mac] = dev
            macs_by_ip.setdefault(dev.ip, [])
            if dev.mac not in macs_by_ip[dev.ip]:
                macs_by_ip[dev.ip].append(dev.mac)

        events: list[Event] = []

        # 1. Detectar conflictos de IP en el mismo barrido
        for ip, macs in macs_by_ip.items():
            if len(macs) > 1:
                conflict_desc = f"Múltiples MACs ({', '.join(macs)}) reclaman la IP {ip}"
                for mac in macs:
                    ev = Event(
                        event_type="ip_conflict",
                        mac=mac,
                        ip=ip,
                        timestamp=ts,
                        details=conflict_desc,
                    )
                    events.append(ev)
                    self._emit(ev)

        # 2. Detectar dispositivos nuevos / reconectados y cambios de IP
        for mac, dev in current_by_mac.items():
            self._missed_counts.pop(mac, None)
            prev = previous_by_mac.get(mac)

            if prev is None:
                ev = Event(
                    event_type="joined",
                    mac=mac,
                    ip=dev.ip,
                    timestamp=ts,
                    details=dev.hostname or dev.vendor,
                )
                events.append(ev)
                self._emit(ev)
            elif prev.get("ip") and prev["ip"] != dev.ip:
                ev = Event(
                    event_type="ip_changed",
                    mac=mac,
                    ip=dev.ip,
                    previous_ip=prev["ip"],
                    timestamp=ts,
                    details=f"IP cambió de {prev['ip']} a {dev.ip}",
                )
                events.append(ev)
                self._emit(ev)

        # 3. Detectar dispositivos que abandonaron la red (respetando grace scans)
        offline_macs: list[str] = []
        for mac, prev in previous_by_mac.items():
            if mac not in current_by_mac:
                misses = self._missed_counts.get(mac, 0) + 1
                if misses >= self._offline_grace_scans:
                    self._missed_counts.pop(mac, None)
                    offline_macs.append(mac)
                    ev = Event(
                        event_type="left",
                        mac=mac,
                        ip=prev.get("ip") or "",
                        timestamp=ts,
                        details=prev.get("hostname") or prev.get("vendor"),
                    )
                    events.append(ev)
                    self._emit(ev)
                else:
                    self._missed_counts[mac] = misses

        # 4. Persistir snapshot actual y bajas
        if current_by_mac:
            snapshot_rows = [
                {
                    "mac": dev.mac,
                    "ip": dev.ip,
                    "hostname": dev.hostname,
                    "vendor": dev.vendor,
                    "subnet": dev.subnet,
                    "device_type": dev.device_type,
                    "os_guess": dev.os_guess,
                    "open_ports": dev.open_ports,
                    "is_online": 1,
                    "last_seen": ts,
                }
                for dev in current_by_mac.values()
            ]
            self._db.save_snapshot(snapshot_rows)

        if offline_macs:
            self._db.mark_offline(offline_macs)

        return events
