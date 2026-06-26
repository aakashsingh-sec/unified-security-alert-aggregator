"""
correlator.py - Deduplication, suppression filtering, and incident correlation.

Pipeline per normalized alert dict (see ingestor.py for the expected shape):
  1. Check fingerprint - if it already exists in `alerts`, skip (duplicate).
  2. Check suppressions - if it matches an active rule, insert with
     status='suppressed' and skip correlation.
  3. Look for an open incident with the same asset_id + alert_type whose
     last_seen is within 2 hours of this alert's event_time.
  4. If found: link the alert to that incident and update incident rollups.
  5. If not found: create a new incident and link the alert to it.

All SQL uses '?' placeholders. No DELETE statements are issued anywhere.
"""

from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timedelta
from typing import Optional

from db import now_iso, recompute_asset_rollups, upsert_asset
from normalizer import mitre_for_alert_type, risk_weight

CORRELATION_WINDOW_HOURS = 2


def _parse_dt(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        from datetime import timezone
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def fingerprint_exists(cur: sqlite3.Cursor, fingerprint: str) -> bool:
    cur.execute("SELECT 1 FROM alerts WHERE fingerprint = ? LIMIT 1", (fingerprint,))
    return cur.fetchone() is not None


def find_active_suppression(
    cur: sqlite3.Cursor, asset_ip: Optional[str], alert_type: str, source_tool: str
) -> Optional[sqlite3.Row]:
    """
    Match active suppression rules. A rule applies if active=1 and each of
    asset_ip / alert_type / source_tool is either NULL (wildcard) in the rule
    or equals the alert's value.
    """
    cur.execute(
        """
        SELECT * FROM suppressions
        WHERE active = 1
          AND (asset_ip IS NULL OR asset_ip = ?)
          AND (alert_type IS NULL OR alert_type = ?)
          AND (source_tool IS NULL OR source_tool = ?)
        LIMIT 1
        """,
        (asset_ip, alert_type, source_tool),
    )
    return cur.fetchone()


def find_correlatable_incident(
    cur: sqlite3.Cursor, asset_id: str, alert_type: str, event_time: str
) -> Optional[sqlite3.Row]:
    """Find an open incident for this asset+type whose last_seen is within the window."""
    cur.execute(
        """
        SELECT * FROM incidents
        WHERE asset_id = ? AND alert_type = ? AND status = 'open'
        ORDER BY last_seen DESC
        LIMIT 5
        """,
        (asset_id, alert_type),
    )
    candidates = cur.fetchall()
    if not candidates:
        return None

    event_dt = _parse_dt(event_time)
    window = timedelta(hours=CORRELATION_WINDOW_HOURS)
    for row in candidates:
        last_seen_dt = _parse_dt(row["last_seen"])
        if abs(event_dt - last_seen_dt) <= window:
            return row
    return None


def _merge_source_tools(existing_csv: str, new_tool: str) -> str:
    tools = set(t.strip() for t in existing_csv.split(",") if t.strip())
    tools.add(new_tool)
    return ",".join(sorted(tools))


def _severity_rank(sev: str) -> int:
    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    return order.get(sev, 0)


def link_alert_to_incident(cur: sqlite3.Cursor, incident_row: sqlite3.Row, alert: dict) -> str:
    """Attach an alert to an existing incident, updating rollup fields. Returns incident_id."""
    incident_id = incident_row["incident_id"]
    new_last_seen = alert["event_time"]
    if _parse_dt(new_last_seen) < _parse_dt(incident_row["first_seen"]):
        # Shouldn't normally happen given ingest order, but keep first_seen earliest.
        first_seen = new_last_seen
    else:
        first_seen = incident_row["first_seen"]
    if _parse_dt(new_last_seen) > _parse_dt(incident_row["last_seen"]):
        last_seen = new_last_seen
    else:
        last_seen = incident_row["last_seen"]

    new_severity = incident_row["severity_normalized"]
    if _severity_rank(alert["severity_normalized"]) > _severity_rank(new_severity):
        new_severity = alert["severity_normalized"]

    source_tools = _merge_source_tools(incident_row["source_tools"], alert["source_tool"])
    risk_score = incident_row["risk_score"] + risk_weight(alert["severity_normalized"])
    alert_count = incident_row["alert_count"] + 1

    cur.execute(
        """
        UPDATE incidents
        SET first_seen = ?, last_seen = ?, alert_count = ?, source_tools = ?,
            risk_score = ?, severity_normalized = ?, updated_at = ?
        WHERE incident_id = ?
        """,
        (first_seen, last_seen, alert_count, source_tools, risk_score, new_severity,
         now_iso(), incident_id),
    )
    return incident_id


def create_incident(cur: sqlite3.Cursor, alert: dict) -> str:
    """Create a brand-new incident seeded from a single alert. Returns incident_id."""
    incident_id = str(uuid.uuid4())
    technique, tactic = alert.get("mitre_technique"), alert.get("mitre_tactic")
    ts = now_iso()
    cur.execute(
        """
        INSERT INTO incidents (
            incident_id, created_at, updated_at, asset_id, alert_type,
            mitre_technique, mitre_tactic, severity_normalized, first_seen,
            last_seen, alert_count, source_tools, risk_score, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open')
        """,
        (
            incident_id, ts, ts, alert["asset_id"], alert["alert_type"],
            technique, tactic, alert["severity_normalized"], alert["event_time"],
            alert["event_time"], 1, alert["source_tool"],
            risk_weight(alert["severity_normalized"]),
        ),
    )
    return incident_id


def process_alert(cur: sqlite3.Cursor, alert: dict) -> str:
    """
    Run one normalized alert through the full dedup -> suppression -> correlation
    pipeline. Inserts a row into `alerts` and returns the resulting status:
    'duplicate', 'suppressed', 'linked', or 'new_incident'.

    Expected `alert` dict keys:
      source_tool, event_time, severity_normalized, severity_raw, asset_ip,
      asset_hostname, alert_type, description, raw_payload, ingest_batch_id,
      fingerprint, alert_id (optional), asset_id (optional)
    """
    fingerprint = alert["fingerprint"]
    if fingerprint_exists(cur, fingerprint):
        return "duplicate"

    asset_id = alert.get("asset_id")
    upsert_asset(cur, asset_id, alert.get("asset_ip"), alert.get("asset_hostname"))

    technique, tactic = mitre_for_alert_type(alert["alert_type"])
    alert["mitre_technique"] = technique
    alert["mitre_tactic"] = tactic

    alert_id = alert.get("alert_id") or str(uuid.uuid4())
    ingested_at = now_iso()

    suppression = find_active_suppression(
        cur, alert.get("asset_ip"), alert["alert_type"], alert["source_tool"]
    )

    if suppression is not None:
        cur.execute(
            """
            INSERT INTO alerts (
                alert_id, source_tool, ingested_at, event_time, severity_normalized,
                severity_raw, asset_id, asset_ip, asset_hostname, alert_type,
                mitre_technique, mitre_tactic, description, raw_payload,
                fingerprint, incident_id, status, ingest_batch_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'suppressed', ?)
            """,
            (
                alert_id, alert["source_tool"], ingested_at, alert["event_time"],
                alert["severity_normalized"], alert.get("severity_raw"), asset_id,
                alert.get("asset_ip"), alert.get("asset_hostname"), alert["alert_type"],
                technique, tactic, alert.get("description"), alert["raw_payload"],
                fingerprint, alert["ingest_batch_id"],
            ),
        )
        return "suppressed"

    existing_incident = find_correlatable_incident(
        cur, asset_id, alert["alert_type"], alert["event_time"]
    )

    if existing_incident is not None:
        incident_id = link_alert_to_incident(cur, existing_incident, alert)
        result = "linked"
    else:
        incident_id = create_incident(cur, alert)
        result = "new_incident"

    cur.execute(
        """
        INSERT INTO alerts (
            alert_id, source_tool, ingested_at, event_time, severity_normalized,
            severity_raw, asset_id, asset_ip, asset_hostname, alert_type,
            mitre_technique, mitre_tactic, description, raw_payload,
            fingerprint, incident_id, status, ingest_batch_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
        """,
        (
            alert_id, alert["source_tool"], ingested_at, alert["event_time"],
            alert["severity_normalized"], alert.get("severity_raw"), asset_id,
            alert.get("asset_ip"), alert.get("asset_hostname"), alert["alert_type"],
            technique, tactic, alert.get("description"), alert["raw_payload"],
            fingerprint, incident_id, alert["ingest_batch_id"],
        ),
    )

    recompute_asset_rollups(cur, asset_id)
    return result


def resolve_incident(
    cur: sqlite3.Cursor,
    incident_id: str,
    new_status: str,
    resolved_by: str = "analyst",
    analyst_notes: Optional[str] = None,
) -> None:
    """
    Fix-once-resolve-everywhere: mark the incident resolved/false_positive and
    flip every linked alert's status to match, in one transaction-scoped call.
    """
    ts = now_iso()
    cur.execute(
        """
        UPDATE incidents
        SET status = ?, resolved_at = ?, resolved_by = ?, updated_at = ?,
            analyst_notes = COALESCE(?, analyst_notes)
        WHERE incident_id = ?
        """,
        (new_status, ts, resolved_by, ts, analyst_notes, incident_id),
    )

    alert_status = "false_positive" if new_status == "false_positive" else "resolved"
    cur.execute(
        """
        UPDATE alerts
        SET status = ?, resolved_at = ?
        WHERE incident_id = ? AND status = 'open'
        """,
        (alert_status, ts, incident_id),
    )

    cur.execute("SELECT asset_id FROM incidents WHERE incident_id = ?", (incident_id,))
    row = cur.fetchone()
    if row and row["asset_id"]:
        recompute_asset_rollups(cur, row["asset_id"])
