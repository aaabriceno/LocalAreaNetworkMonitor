import json
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional, TypeVar

import sqlcipher3
from sqlcipher3 import dbapi2

_SCHEMA_PATH = Path(__file__).parent / "schema.sql"
_T = TypeVar("_T")

# Columnas nuevas para migración segura de bases de datos v1 existentes
_MIGRATIONS: dict[str, list[tuple[str, str]]] = {
    "devices": [
        ("subnet", "TEXT"),
        ("device_type", "TEXT"),
        ("os_guess", "TEXT"),
        ("open_ports", "TEXT"),
        ("is_online", "INTEGER NOT NULL DEFAULT 1"),
        ("first_seen", "REAL"),
    ],
    "events": [
        ("previous_ip", "TEXT"),
        ("details", "TEXT"),
    ],
    "traffic_samples": [
        ("rx_bytes", "INTEGER NOT NULL DEFAULT 0"),
        ("tx_bytes", "INTEGER NOT NULL DEFAULT 0"),
        ("rx_packets", "INTEGER NOT NULL DEFAULT 0"),
        ("tx_packets", "INTEGER NOT NULL DEFAULT 0"),
        ("protocols_json", "TEXT"),
    ],
}


class Database:
    """Capa de persistencia cifrada con SQLCipher y soporte thread-safe con reintentos."""

    def __init__(self, path: str, key: str, max_retries: int = 3):
        if max_retries < 1:
            raise ValueError("max_retries debe ser >= 1")
        self._lock = threading.RLock()
        self._max_retries = max_retries
        self._conn = sqlcipher3.connect(path, check_same_thread=False)
        escaped_key = key.replace("'", "''")
        self._conn.execute(f"PRAGMA key = '{escaped_key}'")
        self._conn.row_factory = dbapi2.Row
        self._init_schema()

    def _run_with_retry(self, op: Callable[[], _T]) -> _T:
        """Ejecuta operaciones SQL con lock y reintento simple ante contención."""
        for attempt in range(self._max_retries):
            try:
                with self._lock:
                    return op()
            except dbapi2.OperationalError as exc:
                if "locked" not in str(exc).lower() or attempt == self._max_retries - 1:
                    raise
                time.sleep(0.05 * (attempt + 1))
        raise RuntimeError("No se pudo completar la operación en la base de datos")  # pragma: no cover

    def _init_schema(self) -> None:
        schema = _SCHEMA_PATH.read_text()
        with self._lock:
            self._conn.executescript(schema)
            self._apply_migrations()
            self._conn.commit()

    def _apply_migrations(self) -> None:
        """Añade columnas faltantes en bases de datos creadas con esquema v1."""
        for table, columns in _MIGRATIONS.items():
            existing = {
                row["name"]
                for row in self._conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            for col_name, col_def in columns:
                if col_name not in existing:
                    self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")

    def save_snapshot(self, devices: list[dict[str, Any]]) -> None:
        """Guarda o actualiza el estado actual de los dispositivos detectados."""
        if not devices:
            return
        normalized: list[dict[str, Any]] = []
        for dev in devices:
            open_ports = dev.get("open_ports")
            if isinstance(open_ports, (list, tuple)):
                open_ports_val: Optional[str] = json.dumps(list(open_ports))
            else:
                open_ports_val = open_ports
            last_seen = dev.get("last_seen")
            normalized.append(
                {
                    "mac": dev["mac"],
                    "ip": dev.get("ip"),
                    "hostname": dev.get("hostname"),
                    "vendor": dev.get("vendor"),
                    "subnet": dev.get("subnet"),
                    "device_type": dev.get("device_type"),
                    "os_guess": dev.get("os_guess"),
                    "open_ports": open_ports_val,
                    "is_online": int(dev.get("is_online", 1)),
                    "first_seen": dev.get("first_seen", last_seen),
                    "last_seen": last_seen,
                }
            )

        def _op() -> None:
            self._conn.executemany(
                """
                INSERT INTO devices (
                    mac, ip, hostname, vendor, subnet, device_type,
                    os_guess, open_ports, is_online, first_seen, last_seen
                )
                VALUES (
                    :mac, :ip, :hostname, :vendor, :subnet, :device_type,
                    :os_guess, :open_ports, :is_online, :first_seen, :last_seen
                )
                ON CONFLICT(mac) DO UPDATE SET
                    ip = excluded.ip,
                    hostname = COALESCE(excluded.hostname, devices.hostname),
                    vendor = COALESCE(excluded.vendor, devices.vendor),
                    subnet = COALESCE(excluded.subnet, devices.subnet),
                    device_type = COALESCE(excluded.device_type, devices.device_type),
                    os_guess = COALESCE(excluded.os_guess, devices.os_guess),
                    open_ports = COALESCE(excluded.open_ports, devices.open_ports),
                    is_online = excluded.is_online,
                    first_seen = COALESCE(devices.first_seen, excluded.first_seen),
                    last_seen = excluded.last_seen
                """,
                normalized,
            )
            self._conn.commit()

        self._run_with_retry(_op)

    def mark_offline(self, macs: list[str]) -> None:
        """Marca como desconectados los dispositivos que salieron de la red."""
        if not macs:
            return

        def _op() -> None:
            self._conn.executemany(
                "UPDATE devices SET is_online = 0 WHERE mac = ?",
                [(mac,) for mac in macs],
            )
            self._conn.commit()

        self._run_with_retry(_op)

    def get_last_known_devices(self, online_only: bool = False) -> list[dict[str, Any]]:
        """Obtiene los dispositivos registrados (todos o solo activos)."""
        def _op() -> list[dict[str, Any]]:
            query = "SELECT * FROM devices"
            if online_only:
                query += " WHERE is_online = 1"
            rows = self._conn.execute(query).fetchall()
            return [dict(row) for row in rows]

        return self._run_with_retry(_op)

    def log_event(
        self,
        event_type: str,
        mac: str,
        ip: str,
        timestamp: float,
        previous_ip: Optional[str] = None,
        details: Optional[str] = None,
    ) -> None:
        """Registra un evento del ciclo de vida de un dispositivo."""
        def _op() -> None:
            self._conn.execute(
                """
                INSERT INTO events (event_type, mac, ip, previous_ip, details, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (event_type, mac, ip, previous_ip, details, timestamp),
            )
            self._conn.commit()

        self._run_with_retry(_op)

    def get_history(self, ip: str) -> list[dict[str, Any]]:
        """Recupera los eventos históricos asociados a una IP ordenados cronológicamente."""
        def _op() -> list[dict[str, Any]]:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE ip = ? ORDER BY timestamp",
                (ip,),
            ).fetchall()
            return [dict(row) for row in rows]

        return self._run_with_retry(_op)

    def get_recent_events(self, limit: int = 50) -> list[dict[str, Any]]:
        """Recupera los eventos más recientes de toda la red."""
        def _op() -> list[dict[str, Any]]:
            rows = self._conn.execute(
                "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

        return self._run_with_retry(_op)

    def save_traffic_sample(
        self,
        ip: str,
        bytes_count: int,
        packet_count: int,
        timestamp: float,
        rx_bytes: int = 0,
        tx_bytes: int = 0,
        rx_packets: int = 0,
        tx_packets: int = 0,
        protocols: Optional[dict[str, int]] = None,
    ) -> None:
        """Guarda una muestra agregada de tráfico por IP (incluye Rx/Tx y protocolos)."""
        protocols_json = json.dumps(protocols) if protocols is not None else None

        def _op() -> None:
            self._conn.execute(
                """
                INSERT INTO traffic_samples (
                    ip, bytes_count, packet_count, rx_bytes, tx_bytes,
                    rx_packets, tx_packets, protocols_json, timestamp
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ip,
                    bytes_count,
                    packet_count,
                    rx_bytes,
                    tx_bytes,
                    rx_packets,
                    tx_packets,
                    protocols_json,
                    timestamp,
                ),
            )
            self._conn.commit()

        self._run_with_retry(_op)

    def get_traffic_history(
        self,
        ip: Optional[str] = None,
        since: Optional[float] = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Consulta muestras históricas de tráfico con filtros opcionales."""
        clauses: list[str] = []
        params: list[Any] = []
        if ip is not None:
            clauses.append("ip = ?")
            params.append(ip)
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        def _op() -> list[dict[str, Any]]:
            rows = self._conn.execute(
                f"SELECT * FROM traffic_samples {where_sql} ORDER BY timestamp DESC LIMIT ?",
                tuple(params),
            ).fetchall()
            return [dict(row) for row in rows]

        return self._run_with_retry(_op)

    def get_top_talkers(
        self,
        since: Optional[float] = None,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Agrega volumen total de tráfico por IP ordenado de mayor a menor consumo."""
        where_sql = "WHERE timestamp >= ?" if since is not None else ""
        params: tuple[Any, ...] = (since, limit) if since is not None else (limit,)

        def _op() -> list[dict[str, Any]]:
            rows = self._conn.execute(
                f"""
                SELECT
                    ip,
                    SUM(bytes_count) AS total_bytes,
                    SUM(packet_count) AS total_packets,
                    SUM(rx_bytes) AS total_rx_bytes,
                    SUM(tx_bytes) AS total_tx_bytes
                FROM traffic_samples
                {where_sql}
                GROUP BY ip
                ORDER BY total_bytes DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [dict(row) for row in rows]

        return self._run_with_retry(_op)

    def log_anomaly(
        self,
        alert_type: str,
        severity: str,
        source_ip: Optional[str],
        source_mac: Optional[str],
        description: str,
        timestamp: float,
        metrics: Optional[dict[str, Any]] = None,
    ) -> None:
        """Persiste una anomalía o patrón sospechoso detectado en la red."""
        metrics_json = json.dumps(metrics) if metrics is not None else None

        def _op() -> None:
            self._conn.execute(
                """
                INSERT INTO anomalies (
                    alert_type, severity, source_ip, source_mac,
                    description, metrics_json, timestamp
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_type,
                    severity,
                    source_ip,
                    source_mac,
                    description,
                    metrics_json,
                    timestamp,
                ),
            )
            self._conn.commit()

        self._run_with_retry(_op)

    def get_anomalies(
        self,
        since: Optional[float] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Recupera alertas y anomalías registradas."""
        where_sql = "WHERE timestamp >= ?" if since is not None else ""
        params: tuple[Any, ...] = (since, limit) if since is not None else (limit,)

        def _op() -> list[dict[str, Any]]:
            rows = self._conn.execute(
                f"SELECT * FROM anomalies {where_sql} ORDER BY timestamp DESC LIMIT ?",
                params,
            ).fetchall()
            return [dict(row) for row in rows]

        return self._run_with_retry(_op)

    def log_dns_queries(self, queries: list[dict[str, Any]]) -> None:
        """Registra consultas DNS observadas pasivamente."""
        if not queries:
            return

        def _op() -> None:
            self._conn.executemany(
                """
                INSERT INTO dns_queries (src_ip, domain, query_type, timestamp)
                VALUES (:src_ip, :domain, :query_type, :timestamp)
                """,
                queries,
            )
            self._conn.commit()

        self._run_with_retry(_op)

    def get_top_domains(
        self,
        src_ip: Optional[str] = None,
        since: Optional[float] = None,
        limit: int = 20,
        include_reverse_dns: bool = False,
    ) -> list[dict[str, Any]]:
        """Devuelve los dominios más consultados para análisis de patrones DNS."""
        clauses: list[str] = []
        params: list[Any] = []
        if src_ip is not None:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since)
        if not include_reverse_dns:
            clauses.append("domain NOT LIKE '%.in-addr.arpa'")
            clauses.append("domain NOT LIKE '%.ip6.arpa'")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        def _op() -> list[dict[str, Any]]:
            rows = self._conn.execute(
                f"""
                SELECT domain, COUNT(*) AS hits, MAX(timestamp) AS last_queried
                FROM dns_queries
                {where_sql}
                GROUP BY domain
                ORDER BY hits DESC
                LIMIT ?
                """,
                tuple(params),
            ).fetchall()
            return [dict(row) for row in rows]

        return self._run_with_retry(_op)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
