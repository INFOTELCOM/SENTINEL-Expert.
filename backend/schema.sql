CREATE TABLE IF NOT EXISTS assets (
 id TEXT PRIMARY KEY, hostname TEXT NOT NULL, os_name TEXT, os_version TEXT, architecture TEXT,
 primary_ip TEXT, mac_addresses TEXT, interfaces_json TEXT, hardware_json TEXT, software_json TEXT,
 listening_ports_json TEXT, uptime_seconds INTEGER, boot_time REAL, cpu_percent REAL, memory_percent REAL,
 disk_percent REAL, site TEXT, subnet TEXT, status TEXT DEFAULT 'unknown',
 first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, source TEXT DEFAULT 'agent'
);
CREATE TABLE IF NOT EXISTS port_scans (
 id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id TEXT, scan_id INTEGER, target_ip TEXT NOT NULL, port INTEGER NOT NULL,
 protocol TEXT DEFAULT 'tcp', state TEXT NOT NULL, service TEXT, scanned_at TEXT NOT NULL,
 FOREIGN KEY(asset_id) REFERENCES assets(id)
);
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id TEXT, timestamp TEXT NOT NULL, source TEXT,
 severity TEXT DEFAULT 'info', event_type TEXT, message TEXT, evidence_json TEXT,
 FOREIGN KEY(asset_id) REFERENCES assets(id)
);
CREATE TABLE IF NOT EXISTS scan_runs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL, finished_at TEXT,
 scope TEXT NOT NULL, hosts_checked INTEGER DEFAULT 0, ports_checked INTEGER DEFAULT 0, findings INTEGER DEFAULT 0,
 status TEXT DEFAULT 'running'
);
CREATE TABLE IF NOT EXISTS url_analyses (
 id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, verdict TEXT NOT NULL, score INTEGER NOT NULL,
 confidence TEXT, result_json TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cve_catalog (
 cve_id TEXT PRIMARY KEY, description TEXT, cvss REAL, severity TEXT, published TEXT, modified TEXT,
 kev INTEGER DEFAULT 0, ransomware INTEGER DEFAULT 0, vendor_project TEXT, product TEXT, raw_json TEXT
);
CREATE TABLE IF NOT EXISTS threat_findings (
 id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id TEXT, rule TEXT NOT NULL, severity TEXT,
 mitre_attack TEXT, evidence_json TEXT, message TEXT, created_at TEXT NOT NULL,
 FOREIGN KEY(asset_id) REFERENCES assets(id)
);
CREATE TABLE IF NOT EXISTS audit_runs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id TEXT, created_at TEXT NOT NULL,
 score INTEGER, level TEXT, findings_json TEXT, FOREIGN KEY(asset_id) REFERENCES assets(id)
);
CREATE TABLE IF NOT EXISTS cve_sync_state (
 source TEXT PRIMARY KEY, last_sync TEXT, item_count INTEGER DEFAULT 0, status TEXT, message TEXT
);

CREATE TABLE IF NOT EXISTS password_security_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_type TEXT NOT NULL,
    score INTEGER,
    risk_level TEXT NOT NULL,
    algorithm TEXT,
    details_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_password_security_audits_created
ON password_security_audits(created_at);

CREATE TABLE IF NOT EXISTS osint_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_osint_scans_created
ON osint_scans(created_at);
