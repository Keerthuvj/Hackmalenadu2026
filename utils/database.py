"""
Database utility — SQLite persistence for incidents and alerts.
"""

import sqlite3
import json
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "db", "incidents.db")
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)


def get_conn():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create tables if not exist."""
    conn = get_conn()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            timestamp TEXT,
            threat_type TEXT,
            severity TEXT,
            confidence REAL,
            source_ip TEXT,
            destination_ip TEXT,
            explanation TEXT,
            playbook TEXT,
            mitre_id TEXT,
            is_false_positive INTEGER DEFAULT 0,
            correlated INTEGER DEFAULT 0,
            correlation_id TEXT,
            raw_json TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            created_at TEXT,
            incident_name TEXT,
            severity TEXT,
            confidence REAL,
            source_ip TEXT,
            threat_types TEXT,
            alert_count INTEGER,
            explanation TEXT,
            playbook TEXT,
            status TEXT DEFAULT 'open',
            raw_json TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
        CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
        CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at);
    """)
    conn.commit()
    conn.close()
    print(f"[DB] Initialized at {DB_PATH}")


def save_alert(alert: dict):
    try:
        conn = get_conn()
        conn.execute("""
            INSERT OR REPLACE INTO alerts
            (alert_id, timestamp, threat_type, severity, confidence, source_ip,
             destination_ip, explanation, playbook, mitre_id, is_false_positive,
             correlated, correlation_id, raw_json)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            alert.get("alert_id"),
            alert.get("timestamp"),
            alert.get("threat_type"),
            alert.get("severity"),
            alert.get("confidence"),
            alert.get("source_ip"),
            alert.get("destination_ip"),
            alert.get("explanation"),
            alert.get("playbook"),
            alert.get("mitre_id"),
            int(alert.get("is_false_positive", False)),
            int(alert.get("correlated", False)),
            alert.get("correlation_id"),
            json.dumps(alert, default=str)
        ))
        conn.commit()
        conn.close()
    except Exception as e:
        pass


def save_incident(incident: dict):
    try:
        conn = get_conn()
        conn.execute("""
            INSERT OR REPLACE INTO incidents
            (incident_id, created_at, incident_name, severity, confidence, source_ip,
             threat_types, alert_count, explanation, playbook, status, raw_json)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            incident.get("incident_id"),
            incident.get("created_at"),
            incident.get("incident_name"),
            incident.get("severity"),
            incident.get("confidence"),
            incident.get("source_ip"),
            json.dumps(incident.get("threat_types", [])),
            incident.get("alert_count", 0),
            incident.get("explanation"),
            incident.get("playbook"),
            incident.get("status", "open"),
            json.dumps(incident, default=str)
        ))
        conn.commit()
        conn.close()
    except Exception as e:
        pass


def get_recent_alerts(n=100) -> list:
    try:
        conn = get_conn()
        rows = conn.execute(
            "SELECT raw_json FROM alerts ORDER BY timestamp DESC LIMIT ?", (n,)
        ).fetchall()
        conn.close()
        return [json.loads(r["raw_json"]) for r in rows]
    except Exception:
        return []


def get_recent_incidents(n=20) -> list:
    try:
        conn = get_conn()
        rows = conn.execute(
            "SELECT raw_json FROM incidents ORDER BY created_at DESC LIMIT ?", (n,)
        ).fetchall()
        conn.close()
        return [json.loads(r["raw_json"]) for r in rows]
    except Exception:
        return []


def get_stats() -> dict:
    try:
        conn = get_conn()
        total_alerts = conn.execute("SELECT COUNT(*) as c FROM alerts").fetchone()["c"]
        by_severity = conn.execute(
            "SELECT severity, COUNT(*) as c FROM alerts GROUP BY severity"
        ).fetchall()
        total_incidents = conn.execute("SELECT COUNT(*) as c FROM incidents").fetchone()["c"]
        fp_count = conn.execute(
            "SELECT COUNT(*) as c FROM alerts WHERE is_false_positive=1"
        ).fetchone()["c"]
        conn.close()
        return {
            "total_alerts": total_alerts,
            "total_incidents": total_incidents,
            "false_positives": fp_count,
            "by_severity": {row["severity"]: row["c"] for row in by_severity}
        }
    except Exception:
        return {}
