CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT,
    hostname TEXT,
    vendor TEXT,
    subnet TEXT,
    device_type TEXT,
    os_guess TEXT,
    open_ports TEXT,
    is_online INTEGER NOT NULL DEFAULT 1,
    first_seen REAL,
    last_seen REAL
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    mac TEXT NOT NULL,
    ip TEXT,
    previous_ip TEXT,
    details TEXT,
    timestamp REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    bytes_count INTEGER NOT NULL,
    packet_count INTEGER NOT NULL,
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    rx_packets INTEGER NOT NULL DEFAULT 0,
    tx_packets INTEGER NOT NULL DEFAULT 0,
    protocols_json TEXT,
    timestamp REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT,
    source_mac TEXT,
    description TEXT NOT NULL,
    metrics_json TEXT,
    timestamp REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_ip TEXT NOT NULL,
    domain TEXT NOT NULL,
    query_type TEXT,
    timestamp REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON events (ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_traffic_ip_ts ON traffic_samples (ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_anomalies_ts ON anomalies (timestamp);
CREATE INDEX IF NOT EXISTS idx_dns_src_ts ON dns_queries (src_ip, timestamp);
