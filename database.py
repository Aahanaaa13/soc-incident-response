import sqlite3
import os
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

DB_PATH = "nexus_soc.db"


def get_connection():
    """Open a connection to the SQLite database."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create the events table if it doesn't already exist. Safe to call on every startup."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            mode TEXT NOT NULL,              -- 'simulation' or 'live'
            src_ip TEXT,
            dst_ip TEXT,
            dst_port INTEGER,
            flow_duration REAL,
            fwd_packets INTEGER,
            bwd_packets INTEGER,
            flow_bytes_per_sec REAL,
            flow_pkts_per_sec REAL,
            syn_flag INTEGER,
            fin_flag INTEGER,
            psh_flag INTEGER,
            fwd_iat_mean REAL,
            pkt_length_mean REAL,
            attack_class TEXT NOT NULL,
            severity TEXT NOT NULL,
            technique_id TEXT,
            technique_name TEXT,
            playbook TEXT,
            response_action TEXT
        )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity)")
    conn.commit()
    conn.close()
    logger.info("Database ready at %s", os.path.abspath(DB_PATH))


def save_event(flow, detections, mode):
    """
    Persist one detection event.
    flow        -> the raw flow/event dict (from simulator.py or packet_capture.flow_to_log)
    detections  -> the list returned by detector.detect_threat() (empty list means BENIGN)
    mode        -> "simulation" or "live"
    """
    hit = detections[0] if detections else None

    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO events (
            timestamp, mode, src_ip, dst_ip, dst_port,
            flow_duration, fwd_packets, bwd_packets,
            flow_bytes_per_sec, flow_pkts_per_sec,
            syn_flag, fin_flag, psh_flag,
            fwd_iat_mean, pkt_length_mean,
            attack_class, severity, technique_id, technique_name,
            playbook, response_action
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
       flow.get("timestamp") or datetime.now().isoformat(),
        mode,
        flow.get("src_ip"),
        flow.get("dst_ip"),
        flow.get("dst_port"),
        flow.get("flow_duration"),
        flow.get("fwd_packets"),
        flow.get("bwd_packets"),
        flow.get("flow_bytes_per_sec"),
        flow.get("flow_pkts_per_sec"),
        flow.get("syn_flag"),
        flow.get("fin_flag"),
        flow.get("psh_flag"),
        flow.get("fwd_iat_mean"),
        flow.get("pkt_length_mean"),
        hit["attack_class"] if hit else "BENIGN",
        hit["severity"] if hit else "NONE",
        hit["technique_id"] if hit else None,
        hit["technique_name"] if hit else None,
        hit["playbook"] if hit else "No action required.",
        hit["response_action"] if hit else "No action taken"
    ))
    conn.commit()
    conn.close()


def get_recent_events(limit=50, severity=None, mode=None):
    """
    Query stored events, most recent first.
    Optional filters: severity ('CRITICAL', 'HIGH', ...), mode ('live', 'simulation')
    """
    conn = get_connection()
    cur = conn.cursor()

    query = "SELECT * FROM events WHERE 1=1"
    params = []

    if severity:
        query += " AND severity = ?"
        params.append(severity)
    if mode:
        query += " AND mode = ?"
        params.append(mode)

    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)

    cur.execute(query, params)
    rows = [dict(row) for row in cur.fetchall()]
    conn.close()
    return rows


def get_event_stats():
    """Summary counts — total events, count per severity, count per attack class."""
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) as total FROM events")
    total = cur.fetchone()["total"]

    cur.execute("SELECT severity, COUNT(*) as count FROM events GROUP BY severity")
    by_severity = {row["severity"]: row["count"] for row in cur.fetchall()}

    cur.execute("SELECT attack_class, COUNT(*) as count FROM events GROUP BY attack_class")
    by_class = {row["attack_class"]: row["count"] for row in cur.fetchall()}

    conn.close()
    return {
        "total_events": total,
        "by_severity": by_severity,
        "by_attack_class": by_class
    }