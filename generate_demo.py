"""
generate_demo.py - Seeds a realistic multi-tool attack-chain scenario through
the full normalizer -> correlator -> SQLite pipeline, then prints a summary.

Run with:  py -3.11 generate_demo.py
Or:        py -3.11 generate_demo.py --reset        (explicit, same as default)
Or:        py -3.11 generate_demo.py --no-reset      (append instead of wiping)

Scenario timeline (T+0 = now, UTC):
  T+0:00  Wazuh        brute_force        WIN-WEBSERVER01
  T+0:17  CrowdStrike   brute_force        WIN-WEBSERVER01
  T+0:31  LogRhythm     brute_force        WIN-WEBSERVER01
  T+1:05  Wazuh        lateral_movement   WEBSERVER01 -> DBSERVER01
  T+1:22  Suricata      port_scan          WIN-WORKSTATION03
  T+1:45  Tenable       vuln_detected      WIN-DBSERVER01 (CVSS 9.8)
  T+2:10  Darktrace     data_exfil         WIN-DBSERVER01
  T+2:30  CrowdStrike   malware            WIN-WORKSTATION03
  (plus a honeypot port_scan used to prove the suppression rule works)

Expected result: exactly 9 raw alerts correlate down to 6 incidents
(strict same-asset + same-alert-type + 2h-window correlation means
DBSERVER01's three different alert types - vuln_detected, data_exfil,
lateral_movement - stay as 3 separate incidents). WIN-DBSERVER01 is the
highest-risk asset.

--reset (default True) wipes all existing rows in alerts, incidents, assets,
ingest_log, and suppressions before reseeding, so re-running this script (or
clicking "Load Demo Data" in the dashboard repeatedly) always produces this
exact 9/6 result instead of stacking duplicate demo runs on top of each
other. This is the one place in the codebase that issues DELETE statements -
it is a demo-data reset utility, not part of the live alert-ingestion path,
so it does not compromise the forensic no-delete guarantee that applies to
real ingested alerts/incidents.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import datetime, timedelta, timezone

from correlator import process_alert
from db import db_cursor, init_db, now_iso
from ingestor import (
    ingest_mock_batch,
    parse_crowdstrike_event,
    parse_darktrace_event,
    parse_logrhythm_event,
    parse_tenable_event,
)
from mock_generator import (
    make_crowdstrike_event,
    make_darktrace_event,
    make_logrhythm_event,
    make_tenable_event,
)
from normalizer import make_asset_id, make_fingerprint, normalize_wazuh_severity, normalize_suricata_severity

WEBSERVER = {"ip": "10.0.0.5", "hostname": "WIN-WEBSERVER01"}
DBSERVER = {"ip": "10.0.0.45", "hostname": "WIN-DBSERVER01"}
WORKSTATION = {"ip": "10.0.1.8", "hostname": "WIN-WORKSTATION03"}
HONEYPOT = {"ip": "10.0.0.99", "hostname": "HONEYPOT-01"}


def _t(base: datetime, minutes: int) -> datetime:
    return base + timedelta(minutes=minutes)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _wazuh_raw_alert(level: int, ip: str, hostname: str, group: str, description: str, dt: datetime) -> dict:
    return {
        "rule": {"level": level, "description": description, "groups": [group]},
        "agent": {"ip": ip, "name": hostname},
        "timestamp": _iso(dt),
    }


def _suricata_raw_line(severity: int, src_ip: str, signature: str, category: str, dt: datetime) -> str:
    record = {
        "event_type": "alert",
        "src_ip": src_ip,
        "timestamp": _iso(dt),
        "alert": {"severity": severity, "signature": signature, "category": category},
    }
    return json.dumps(record)


def reset_demo_data(cur: sqlite3.Cursor) -> None:
    """
    Wipe all rows from every table before reseeding. Order matters because of
    the foreign-key relationships declared in the schema (alerts references
    incidents/assets/ingest_log, incidents references assets).
    """
    cur.execute("DELETE FROM alerts")
    cur.execute("DELETE FROM incidents")
    cur.execute("DELETE FROM assets")
    cur.execute("DELETE FROM ingest_log")
    cur.execute("DELETE FROM suppressions")


def seed_suppression(cur) -> None:
    """HONEYPOT-01 gets a standing suppression for port_scan across all tools."""
    import uuid

    cur.execute(
        """
        INSERT INTO suppressions (suppression_id, asset_ip, alert_type, source_tool, reason, created_at, created_by, active)
        VALUES (?, ?, ?, NULL, ?, ?, 'analyst', 1)
        """,
        (str(uuid.uuid4()), HONEYPOT["ip"], "port_scan", "Honeypot expected to attract scans", now_iso()),
    )


def seed_wazuh_alert(cur, level, ip, hostname, group, description, dt, batch_id, alert_type_override=None):
    from ingestor import WAZUH_GROUP_MAP, _base_alert

    # WAZUH_GROUP_MAP covers the standard rule groups Wazuh ships with. The
    # attack-chain narrative also needs a "lateral_movement" data point, which
    # isn't one of Wazuh's native groups - real-world teams typically add a
    # custom decoder/rule group for this. alert_type_override mimics that
    # custom-rule mapping without touching the canonical WAZUH_GROUP_MAP.
    alert_type = alert_type_override or WAZUH_GROUP_MAP.get(group, "other")
    severity_normalized = normalize_wazuh_severity(level)
    raw = _wazuh_raw_alert(level, ip, hostname, group, description, dt)
    alert = _base_alert(
        "Wazuh", _iso(dt), severity_normalized, level, ip, hostname, alert_type,
        description, raw, batch_id,
    )
    return process_alert(cur, alert)


def seed_suricata_alert(cur, severity, src_ip, signature, category, dt, batch_id):
    from ingestor import SURICATA_CATEGORY_MAP, _base_alert

    line = _suricata_raw_line(severity, src_ip, signature, category, dt)
    record = json.loads(line)
    severity_normalized = normalize_suricata_severity(severity)
    alert_type = SURICATA_CATEGORY_MAP.get(category, "other")
    alert = _base_alert(
        "Suricata", _iso(dt), severity_normalized, severity, src_ip, None,
        alert_type, signature, record, batch_id,
    )
    return process_alert(cur, alert)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Seed the attack-chain demo scenario.")
    parser.add_argument(
        "--reset",
        dest="reset",
        action="store_true",
        default=True,
        help="Wipe all existing data before reseeding (default: True).",
    )
    parser.add_argument(
        "--no-reset",
        dest="reset",
        action="store_false",
        help="Append demo data on top of whatever is already in the database.",
    )
    return parser.parse_args()


def main(reset: bool = True) -> None:
    init_db()
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=3)

    results = []

    with db_cursor() as cur:
        if reset:
            reset_demo_data(cur)

        seed_suppression(cur)

        from ingestor import start_ingest_batch, finish_ingest_batch

        # --- Wazuh batch: brute_force + lateral_movement -------------------
        wazuh_batch = start_ingest_batch(cur, "Wazuh", "synthetic")
        r1 = seed_wazuh_alert(
            cur, 10, WEBSERVER["ip"], WEBSERVER["hostname"], "authentication_failed",
            "Multiple authentication failures detected", _t(base, 0), wazuh_batch,
        )
        results.append(("Wazuh", "brute_force", WEBSERVER["hostname"], r1))

        r2 = seed_wazuh_alert(
            cur, 11, DBSERVER["ip"], DBSERVER["hostname"], "syscheck",
            "Unexpected privileged session originating from WEBSERVER01", _t(base, 65), wazuh_batch,
            alert_type_override="lateral_movement",
        )
        results.append(("Wazuh", "lateral_movement", DBSERVER["hostname"], r2))
        finish_ingest_batch(cur, wazuh_batch, "success", 2, 2, 0)

        # --- Suricata: port_scan on workstation (will be processed normally,
        #     NOT honeypot, so it is not suppressed) ---------------------------
        suricata_batch = start_ingest_batch(cur, "Suricata", "synthetic")
        r3 = seed_suricata_alert(
            cur, 3, WORKSTATION["ip"], "Potentially Bad Traffic - port sweep",
            "Potentially Bad Traffic", _t(base, 82), suricata_batch,
        )
        results.append(("Suricata", "port_scan", WORKSTATION["hostname"], r3))
        finish_ingest_batch(cur, suricata_batch, "success", 1, 1, 0)

        # --- CrowdStrike: brute_force (correlate with Wazuh) + malware -------
        cs_events = [
            make_crowdstrike_event(
                WEBSERVER["ip"], WEBSERVER["hostname"], severity="High",
                tactic="Credential Access", technique="Brute Force",
                event_dt=_t(base, 17), description="Brute force credential attack detected",
            ),
            make_crowdstrike_event(
                WORKSTATION["ip"], WORKSTATION["hostname"], severity="Critical",
                tactic="Execution", technique="Malware",
                event_dt=_t(base, 150), description="Ransomware-family malware detected",
            ),
        ]
        cs_result = ingest_mock_batch(cur, "CrowdStrike", cs_events, parse_crowdstrike_event, process_alert, "synthetic")
        results.append(("CrowdStrike", "brute_force", WEBSERVER["hostname"], "see batch"))
        results.append(("CrowdStrike", "malware", WORKSTATION["hostname"], "see batch"))

        # --- LogRhythm: brute_force (correlate with Wazuh + CrowdStrike) -----
        lr_events = [
            make_logrhythm_event(
                WEBSERVER["ip"], WEBSERVER["hostname"], event_type="Authentication Failure",
                risk_score=78, event_dt=_t(base, 31),
                message="Multiple authentication failures detected",
            ),
        ]
        lr_result = ingest_mock_batch(cur, "LogRhythm", lr_events, parse_logrhythm_event, process_alert, "synthetic")
        results.append(("LogRhythm", "brute_force", WEBSERVER["hostname"], "see batch"))

        # --- Tenable: vuln_detected on DBSERVER -------------------------------
        tn_events = [
            make_tenable_event(
                DBSERVER["ip"], DBSERVER["hostname"], plugin_name="Apache Multiple Vulnerabilities",
                cvss_base_score=9.8, severity=3, event_dt=_t(base, 105),
                description="Apache 2.4.51 vulnerable to CVE-2021-41773",
            ),
        ]
        tn_result = ingest_mock_batch(cur, "Tenable", tn_events, parse_tenable_event, process_alert, "synthetic")
        results.append(("Tenable", "vuln_detected", DBSERVER["hostname"], "see batch"))

        # --- Darktrace: data_exfil on DBSERVER --------------------------------
        dt_events = [
            make_darktrace_event(
                DBSERVER["ip"], DBSERVER["hostname"], score=0.92, category="Critical",
                model_name="Anomalous Connection / Possible Data Exfiltration",
                event_dt=_t(base, 130),
            ),
        ]
        dt_result = ingest_mock_batch(cur, "Darktrace", dt_events, parse_darktrace_event, process_alert, "synthetic")
        results.append(("Darktrace", "data_exfil", DBSERVER["hostname"], "see batch"))

        # --- Honeypot port scan to prove suppression works --------------------
        honeypot_batch = start_ingest_batch(cur, "Suricata", "synthetic")
        r_hp = seed_suricata_alert(
            cur, 4, HONEYPOT["ip"], "Potentially Bad Traffic - recon sweep",
            "Potentially Bad Traffic", _t(base, 5), honeypot_batch,
        )
        results.append(("Suricata", "port_scan (honeypot, expect suppressed)", HONEYPOT["hostname"], r_hp))
        finish_ingest_batch(cur, honeypot_batch, "success", 1, 1, 0)

        # --- Summary queries ---------------------------------------------------
        cur.execute("SELECT COUNT(*) AS c FROM alerts")
        total_alerts = cur.fetchone()["c"]

        cur.execute("SELECT COUNT(*) AS c FROM incidents")
        total_incidents = cur.fetchone()["c"]

        cur.execute(
            """
            SELECT a.hostname, a.risk_score_total, a.open_incident_count
            FROM assets a
            ORDER BY a.risk_score_total DESC
            """
        )
        asset_rows = cur.fetchall()

        cur.execute(
            """
            SELECT incident_id, asset_id, alert_type, severity_normalized, alert_count,
                   source_tools, risk_score, status
            FROM incidents
            ORDER BY risk_score DESC
            """
        )
        incident_rows = cur.fetchall()

        cur.execute("SELECT hostname, asset_id FROM assets")
        asset_lookup = {row["asset_id"]: row["hostname"] for row in cur.fetchall()}

    print("=" * 78)
    print("DEMO SCENARIO SEEDED")
    print("=" * 78)
    print(f"Total raw alerts ingested : {total_alerts}")
    print(f"Total incidents created   : {total_incidents}")
    print()
    print("-- Risk leaderboard (by asset) --")
    print(f"{'Hostname':<22}{'Risk Score':<12}{'Open Incidents':<16}")
    for row in asset_rows:
        print(f"{row['hostname'] or 'unknown':<22}{row['risk_score_total']:<12}{row['open_incident_count']:<16}")
    print()
    print("-- Incidents (highest risk first) --")
    print(f"{'Asset':<22}{'Alert Type':<20}{'Sev':<10}{'Count':<7}{'Tools':<28}{'Risk':<6}{'Status':<10}")
    for row in incident_rows:
        hostname = asset_lookup.get(row["asset_id"], row["asset_id"] or "unknown")
        print(
            f"{hostname:<22}{row['alert_type']:<20}{row['severity_normalized']:<10}"
            f"{row['alert_count']:<7}{row['source_tools']:<28}{row['risk_score']:<6}{row['status']:<10}"
        )
    print()
    print("Expected: 9 raw alerts -> 6 incidents, WIN-DBSERVER01 = highest risk asset.")
    print("Done. Launch the dashboard with: py -3.11 -m streamlit run app.py")


if __name__ == "__main__":
    args = parse_args()
    main(reset=args.reset)
