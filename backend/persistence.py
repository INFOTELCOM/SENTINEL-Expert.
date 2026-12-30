import sqlite3
import json
from pathlib import Path
from datetime import datetime, timezone

DB_PATH = Path(__file__).resolve().parent / "sentinel_data.db"

def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    return db

def init_db():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS assets (
            id TEXT PRIMARY KEY,
            hostname TEXT,
            ip TEXT,
            status TEXT DEFAULT 'unknown',
            data TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id TEXT,
            event_type TEXT,
            data TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            data TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """)

def save_asset(asset):
    init_db()
    data = dict(asset)
    ip = str(data.get("ip") or data.get("ip_address") or "")
    hostname = str(data.get("hostname") or data.get("name") or ip)
    asset_id = str(data.get("id") or ip or hostname)
    if not asset_id:
        raise ValueError("Un équipement doit avoir un id, une IP ou un hostname.")

    status = str(data.get("status") or data.get("state") or "unknown")
    now = datetime.now(timezone.utc).isoformat()

    with connect() as db:
        db.execute("""
        INSERT INTO assets(id, hostname, ip, status, data, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          hostname=excluded.hostname,
          ip=excluded.ip,
          status=excluded.status,
          data=excluded.data,
          updated_at=excluded.updated_at
        """, (asset_id, hostname, ip, status,
              json.dumps(data, ensure_ascii=False, default=str), now))
    return asset_id

def save_event(event, asset_id=None):
    init_db()
    data = dict(event) if isinstance(event, dict) else {"message": str(event)}
    now = datetime.now(timezone.utc).isoformat()
    with connect() as db:
        db.execute(
            "INSERT INTO events(asset_id,event_type,data,created_at) VALUES(?,?,?,?)",
            (asset_id or data.get("asset_id"),
             str(data.get("type") or data.get("event_type") or "info"),
             json.dumps(data, ensure_ascii=False, default=str), now)
        )

def save_scan(scan):
    init_db()
    data = dict(scan) if isinstance(scan, dict) else {"result": scan}
    now = datetime.now(timezone.utc).isoformat()
    with connect() as db:
        db.execute(
            "INSERT INTO scans(data,created_at) VALUES(?,?)",
            (json.dumps(data, ensure_ascii=False, default=str), now)
        )

def get_assets():
    init_db()
    with connect() as db:
        rows = db.execute("SELECT data FROM assets ORDER BY updated_at DESC").fetchall()
    return [json.loads(row["data"]) for row in rows]

def get_events(limit=200):
    init_db()
    with connect() as db:
        rows = db.execute(
            "SELECT data FROM events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [json.loads(row["data"]) for row in rows]

def get_scans(limit=100):
    init_db()
    with connect() as db:
        rows = db.execute(
            "SELECT data FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [json.loads(row["data"]) for row in rows]

def get_overview():
    assets = get_assets()
    events = get_events()
    online = sum(
        1 for a in assets
        if str(a.get("status", a.get("state", ""))).lower()
        in ("online", "up", "active", "connected")
    )
    ports = set()
    for asset in assets:
        values = asset.get("ports", [])
        if isinstance(values, list):
            for port in values:
                ports.add(str(port.get("port")) if isinstance(port, dict) else str(port))
    return {
        "assets": len(assets),
        "devices": len(assets),
        "online": online,
        "ports": len(ports),
        "events": len(events)
    }

init_db()
