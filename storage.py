import sqlite3
import threading
from pathlib import Path
from typing import Any

from config import DB_PATH

_conn_lock = threading.Lock()
_shared_conn: sqlite3.Connection | None = None


def _configure(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.row_factory = sqlite3.Row


def get_shared_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    global _shared_conn
    with _conn_lock:
        if _shared_conn is None:
            _shared_conn = sqlite3.connect(
                db_path, timeout=5.0, check_same_thread=False
            )
            _configure(_shared_conn)
        return _shared_conn


def get_connection(db_path: Path = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=5.0, check_same_thread=False)
    _configure(conn)
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        iface TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        proto TEXT NOT NULL,
        signature TEXT NOT NULL,
        severity INTEGER NOT NULL,
        source TEXT NOT NULL,
        evidence_ref TEXT NOT NULL,
        anomaly_score REAL NOT NULL DEFAULT 0.5
    )
    """)
    cur.execute("PRAGMA table_info(alerts)")
    cols = [row[1] for row in cur.fetchall()]
    if "anomaly_score" not in cols:
        cur.execute(
            "ALTER TABLE alerts ADD COLUMN anomaly_score REAL NOT NULL DEFAULT 0.5"
        )
    conn.commit()
    conn.close()


def save_alert(alert: dict[str, Any], db_path: Path = DB_PATH) -> int:
    conn = get_connection(db_path)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO alerts (
            timestamp, iface, src_ip, dst_ip, proto,
            signature, severity, source, evidence_ref, anomaly_score
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            alert["timestamp"],
            alert["iface"],
            alert["src_ip"],
            alert["dst_ip"],
            alert["proto"],
            alert["signature"],
            alert["severity"],
            alert["source"],
            alert["evidence_ref"],
            alert.get("anomaly_score", 0.5),
        ),
    )
    row_id = cur.lastrowid
    conn.commit()
    conn.close()
    return int(row_id)


def get_alerts(limit: int = 50, db_path: Path = DB_PATH) -> list[dict[str, Any]]:
    with _conn_lock:
        conn = get_shared_connection(db_path)
        cur = conn.cursor()
        rows = cur.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


def clear_alerts(db_path: Path = DB_PATH) -> None:
    with _conn_lock:
        conn = get_shared_connection(db_path)
        cur = conn.cursor()
        cur.execute("DELETE FROM alerts")
        conn.commit()


def get_recent_alert_stats(
    window_seconds: int = 60, db_path: Path = DB_PATH
) -> dict[str, Any]:
    with _conn_lock:
        conn = get_shared_connection(db_path)
        cur = conn.cursor()
        rows = cur.execute(
            "SELECT src_ip, signature FROM alerts ORDER BY id DESC LIMIT 200"
        ).fetchall()
    by_ip: dict[str, int] = {}
    by_sig: dict[str, int] = {}
    for r in rows:
        by_ip[r["src_ip"]] = by_ip.get(r["src_ip"], 0) + 1
        by_sig[r["signature"]] = by_sig.get(r["signature"], 0) + 1
    return {"total": len(rows), "by_ip": by_ip, "by_sig": by_sig}