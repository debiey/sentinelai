"""SentinelAI — Incident database (SQLite)"""

import sqlite3
import json
from datetime import datetime
from pathlib import Path

DB_PATH = Path.home() / ".sentinel" / "incidents.db"


def get_conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT NOT NULL,
                type        TEXT NOT NULL,
                severity    TEXT NOT NULL,
                summary     TEXT NOT NULL,
                details     TEXT NOT NULL,
                explanation TEXT,
                resolved    INTEGER DEFAULT 0
            )
        """)
        conn.commit()


def log_incident(type_: str, severity: str, summary: str, details: dict, explanation: str = None) -> int:
    with get_conn() as conn:
        cur = conn.execute("""
            INSERT INTO incidents (timestamp, type, severity, summary, details, explanation)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            datetime.now().isoformat(),
            type_,
            severity,
            summary,
            json.dumps(details),
            explanation,
        ))
        conn.commit()
        return cur.lastrowid


def get_incidents(limit: int = 20, unresolved_only: bool = False) -> list:
    with get_conn() as conn:
        query = "SELECT * FROM incidents"
        if unresolved_only:
            query += " WHERE resolved = 0"
        query += " ORDER BY timestamp DESC LIMIT ?"
        rows = conn.execute(query, (limit,)).fetchall()
        return [dict(r) for r in rows]


def get_incident(id_: int) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM incidents WHERE id = ?", (id_,)).fetchone()
        return dict(row) if row else None


def resolve_incident(id_: int):
    with get_conn() as conn:
        conn.execute("UPDATE incidents SET resolved = 1 WHERE id = ?", (id_,))
        conn.commit()


def update_explanation(id_: int, explanation: str):
    with get_conn() as conn:
        conn.execute("UPDATE incidents SET explanation = ? WHERE id = ?", (explanation, id_))
        conn.commit()
