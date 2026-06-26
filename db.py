"""
db.py - Database layer for the Unified Security Alert Aggregator.

Responsibilities:
- Open SQLite connections with security/forensic hardening PRAGMAs applied.
- Create the 5-table schema if it does not already exist.
- Provide small, parameterized helper functions used by the rest of the app.

Design notes:
- Every query in this codebase uses '?' placeholders. No f-strings are used
  to build SQL strings anywhere in this project.
- There are no DELETE statements anywhere. Alerts/incidents are only ever
  updated via their `status` field, preserving forensic integrity.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Iterator, Optional

DEFAULT_DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "alerts.db")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id            TEXT PRIMARY KEY,
    source_tool         TEXT NOT NULL,
    ingested_at         TEXT NOT NULL,
    event_time          TEXT NOT NULL,
    severity_normalized TEXT NOT NULL CHECK(severity_normalized IN ('critical','high','medium','low','info')),
    severity_raw        TEXT,
    asset_id            TEXT,
    asset_ip            TEXT,
    asset_hostname      TEXT,
    alert_type          TEXT NOT NULL,
    mitre_technique     TEXT,
    mitre_tactic        TEXT,
    description         TEXT,
    raw_payload         TEXT NOT NULL,
    fingerprint         TEXT NOT NULL UNIQUE,
    incident_id         TEXT,
    status              TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','resolved','false_positive','suppressed')),
    resolved_at         TEXT,
    ingest_batch_id     TEXT NOT NULL,
    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id),
    FOREIGN KEY (asset_id) REFERENCES assets(asset_id),
    FOREIGN KEY (ingest_batch_id) REFERENCES ingest_log(batch_id)
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id         TEXT PRIMARY KEY,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    asset_id            TEXT,
    alert_type          TEXT NOT NULL,
    mitre_technique     TEXT,
    mitre_tactic        TEXT,
    severity_normalized TEXT NOT NULL,
    first_seen          TEXT NOT NULL,
    last_seen           TEXT NOT NULL,
    alert_count         INTEGER NOT NULL DEFAULT 1,
    source_tools        TEXT NOT NULL,
    risk_score          INTEGER NOT NULL DEFAULT 0,
    status              TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','resolved','false_positive')),
    resolved_at          TEXT,
    resolved_by          TEXT,
    analyst_notes        TEXT,
    FOREIGN KEY (asset_id) REFERENCES assets(asset_id)
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id            TEXT PRIMARY KEY,
    ip_address           TEXT,
    hostname             TEXT,
    display_name         TEXT,
    os                   TEXT,
    environment          TEXT DEFAULT 'unknown' CHECK(environment IN ('production','staging','dev','unknown')),
    asset_type           TEXT DEFAULT 'unknown' CHECK(asset_type IN ('server','workstation','network','iot','unknown')),
    owner                TEXT,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    open_incident_count  INTEGER DEFAULT 0,
    risk_score_total     INTEGER DEFAULT 0,
    last_alert_at        TEXT
);

CREATE TABLE IF NOT EXISTS ingest_log (
    batch_id            TEXT PRIMARY KEY,
    source_tool         TEXT NOT NULL,
    started_at          TEXT NOT NULL,
    completed_at        TEXT,
    status              TEXT NOT NULL DEFAULT 'running' CHECK(status IN ('running','success','partial','failed')),
    alerts_fetched      INTEGER DEFAULT 0,
    alerts_new          INTEGER DEFAULT 0,
    alerts_duplicate    INTEGER DEFAULT 0,
    error_message       TEXT,
    ingest_mode         TEXT DEFAULT 'manual' CHECK(ingest_mode IN ('scheduled','manual','synthetic'))
);

CREATE TABLE IF NOT EXISTS suppressions (
    suppression_id      TEXT PRIMARY KEY,
    asset_ip            TEXT,
    alert_type          TEXT,
    source_tool         TEXT,
    reason              TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    created_by          TEXT DEFAULT 'analyst',
    active              INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON alerts(fingerprint);
CREATE INDEX IF NOT EXISTS idx_alerts_asset_type ON alerts(asset_id, alert_type);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);
CREATE INDEX IF NOT EXISTS idx_incidents_asset ON incidents(asset_id);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
"""


def get_db_path() -> str:
    """Resolve the database path, preferring st.secrets if Streamlit is running."""
    try:
        import streamlit as st  # type: ignore

        if "database" in st.secrets and "path" in st.secrets["database"]:
            return st.secrets["database"]["path"]
    except Exception:
        pass
    return DEFAULT_DB_PATH


def _apply_pragmas(conn: sqlite3.Connection) -> None:
    """Apply the required SQLite hardening PRAGMAs on every connection open."""
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=FULL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA secure_delete=ON;")
    conn.execute("PRAGMA temp_store=MEMORY;")


def get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Open a new connection with PRAGMAs applied and row factory set."""
    path = db_path or get_db_path()
    conn = sqlite3.connect(path, detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    _apply_pragmas(conn)
    return conn


@contextmanager
def db_cursor(db_path: Optional[str] = None) -> Iterator[sqlite3.Cursor]:
    """Context manager yielding a cursor, committing on success, closing always."""
    conn = get_connection(db_path)
    try:
        cur = conn.cursor()
        yield cur
        conn.commit()
    finally:
        conn.close()


def init_db(db_path: Optional[str] = None) -> None:
    """Create all tables/indexes if they do not already exist."""
    conn = get_connection(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()


def now_iso() -> str:
    """Timezone-aware UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Asset helpers
# ---------------------------------------------------------------------------

def upsert_asset(
    cur: sqlite3.Cursor,
    asset_id: str,
    ip_address: Optional[str],
    hostname: Optional[str],
    environment: str = "unknown",
    asset_type: str = "unknown",
) -> None:
    """Insert an asset if new, otherwise leave existing row untouched (besides timestamps)."""
    ts = now_iso()
    cur.execute(
        """
        INSERT INTO assets (asset_id, ip_address, hostname, display_name, environment,
                             asset_type, created_at, updated_at, last_alert_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(asset_id) DO UPDATE SET
            ip_address = excluded.ip_address,
            hostname = excluded.hostname,
            last_alert_at = excluded.last_alert_at,
            updated_at = excluded.updated_at
        """,
        (asset_id, ip_address, hostname, hostname, environment, asset_type, ts, ts, ts),
    )


def recompute_asset_rollups(cur: sqlite3.Cursor, asset_id: str) -> None:
    """Recalculate open_incident_count and risk_score_total for one asset."""
    cur.execute(
        """
        SELECT COUNT(*) AS cnt, COALESCE(SUM(risk_score), 0) AS total
        FROM incidents
        WHERE asset_id = ? AND status = 'open'
        """,
        (asset_id,),
    )
    row = cur.fetchone()
    open_count = row["cnt"] if row else 0
    risk_total = row["total"] if row else 0
    cur.execute(
        """
        UPDATE assets
        SET open_incident_count = ?, risk_score_total = ?, updated_at = ?
        WHERE asset_id = ?
        """,
        (open_count, risk_total, now_iso(), asset_id),
    )
