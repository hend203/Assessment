-- Schema for the Network Audit Platform. Created automatically by app.py (init_db),
-- or manually:  sqlite3 instance/audit.db < schema.sql
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT NOT NULL UNIQUE,
    vendor TEXT,
    source_file TEXT,
    loopback0_present INTEGER NOT NULL DEFAULT 0,
    loopback0_ip TEXT,
    ospf_enabled INTEGER NOT NULL DEFAULT 0,
    ospf_router_id TEXT,
    ospf_areas TEXT,
    bgp_enabled INTEGER NOT NULL DEFAULT 0,
    bgp_asn TEXT,
    bgp_router_id TEXT,
    uploaded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS interfaces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    ip TEXT,
    prefixlen INTEGER,
    subnet TEXT,
    description TEXT,
    shutdown INTEGER NOT NULL DEFAULT 0,
    is_loopback INTEGER NOT NULL DEFAULT 0,
    ospf_area TEXT
);
CREATE TABLE IF NOT EXISTS routing_protocols (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL,            -- 'OSPF' or 'BGP'
    process_or_as TEXT,
    router_id TEXT,
    areas TEXT                         -- OSPF only, comma separated
);
CREATE TABLE IF NOT EXISTS ospf_networks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    network TEXT, wildcard TEXT, area TEXT
);
CREATE TABLE IF NOT EXISTS bgp_neighbors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    neighbor_ip TEXT NOT NULL, remote_as TEXT
);
CREATE TABLE IF NOT EXISTS acl_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    acl_name TEXT NOT NULL, kind TEXT, action TEXT, rule_text TEXT
);
CREATE TABLE IF NOT EXISTS log_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    device_name TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    severity TEXT, category TEXT, event_type TEXT, interface TEXT, bgp_neighbor TEXT,
    source_ip TEXT, threshold REAL, sensor TEXT, duration_seconds INTEGER,
    risk_level TEXT NOT NULL DEFAULT 'None',
    message TEXT, source_file TEXT
);
CREATE TABLE IF NOT EXISTS log_risks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    device_name TEXT NOT NULL,
    event TEXT, event_detail TEXT, count INTEGER,
    first_seen TEXT, last_seen TEXT, risk_level TEXT, recommendation TEXT, reason TEXT
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_name TEXT NOT NULL,
    start_time TEXT, end_time TEXT, families TEXT, risk_level TEXT, hypothesis TEXT, timeline TEXT
);
CREATE TABLE IF NOT EXISTS validation_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
    hostname TEXT,
    check_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PASS','WARN','FAIL')),
    message TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_interfaces_device ON interfaces(device_id);
CREATE INDEX IF NOT EXISTS idx_events_device ON log_events(device_name);
CREATE INDEX IF NOT EXISTS idx_events_time ON log_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_validation_status ON validation_results(status);

CREATE TABLE IF NOT EXISTS agent_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    goal TEXT NOT NULL,
    mode TEXT NOT NULL,              -- llm | offline
    provider TEXT,
    steps_json TEXT NOT NULL,
    report TEXT NOT NULL,
    notice TEXT,
    duration_ms INTEGER
);