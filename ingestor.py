"""
ingestor.py - Tool connectors: Wazuh (real REST API), Suricata (real eve.json
tail), and parsers for the 4 mocked tools (LogRhythm, CrowdStrike, Tenable,
Darktrace).

Every connector:
  - opens/updates a row in `ingest_log` (batch_id, started_at, completed_at,
    status, alerts_fetched/new/duplicate, error_message, ingest_mode)
  - wraps each field-extraction in try/except so one malformed record never
    crashes the whole batch - errors are logged and that record is skipped
  - returns normalized alert dicts ready for correlator.process_alert()

No credentials are ever hardcoded. Wazuh/Suricata connection details come
from st.secrets when running inside Streamlit.
"""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Callable, Iterable, List, Optional

from db import now_iso
from normalizer import (
    make_asset_id,
    make_fingerprint,
    normalize_logrhythm_severity,
    normalize_string_severity,
    normalize_suricata_severity,
    normalize_tenable_severity,
    normalize_wazuh_severity,
)

# ---------------------------------------------------------------------------
# Mapping tables
# ---------------------------------------------------------------------------

WAZUH_GROUP_MAP = {
    "authentication_failed": "brute_force",
    "authentication_failures": "brute_force",
    "web": "vuln_detected",
    "attack": "malware",
    "intrusion_detection": "port_scan",
    "syscheck": "policy_violation",
    "ossec": "policy_violation",
}

SURICATA_CATEGORY_MAP = {
    "Attempted Information Leak": "recon",
    "Information Leak": "recon",
    "Attempted Administrator Privilege Gain": "malware",
    "Attempted User Privilege Gain": "lateral_movement",
    "Potentially Bad Traffic": "port_scan",
    "Network Trojan Detected": "malware",
    "A Network Trojan was detected": "malware",
}

CROWDSTRIKE_TECHNIQUE_MAP = {
    "Brute Force": "brute_force",
    "Port Scan": "port_scan",
    "Vulnerability": "vuln_detected",
    "Malware": "malware",
    "Lateral Movement": "lateral_movement",
    "Data Exfiltration": "data_exfil",
    "Reconnaissance": "recon",
}

LOGRHYTHM_EVENTTYPE_MAP = {
    "Authentication Failure": "brute_force",
    "Port Scan Detected": "port_scan",
    "Malware Detected": "malware",
    "Policy Violation": "policy_violation",
}

DARKTRACE_MODEL_KEYWORDS = [
    ("Data Exfiltration", "data_exfil"),
    ("Exfiltration", "data_exfil"),
    ("Port Scan", "port_scan"),
    ("Scanning", "port_scan"),
    ("Lateral", "lateral_movement"),
    ("Malware", "malware"),
    ("Brute", "brute_force"),
    ("Recon", "recon"),
]


def _new_batch_id() -> str:
    return str(uuid.uuid4())


def start_ingest_batch(cur: sqlite3.Cursor, source_tool: str, ingest_mode: str = "manual") -> str:
    batch_id = _new_batch_id()
    cur.execute(
        """
        INSERT INTO ingest_log (batch_id, source_tool, started_at, status, ingest_mode)
        VALUES (?, ?, ?, 'running', ?)
        """,
        (batch_id, source_tool, now_iso(), ingest_mode),
    )
    return batch_id


def finish_ingest_batch(
    cur: sqlite3.Cursor,
    batch_id: str,
    status: str,
    fetched: int,
    new: int,
    duplicate: int,
    error_message: Optional[str] = None,
) -> None:
    cur.execute(
        """
        UPDATE ingest_log
        SET completed_at = ?, status = ?, alerts_fetched = ?, alerts_new = ?,
            alerts_duplicate = ?, error_message = ?
        WHERE batch_id = ?
        """,
        (now_iso(), status, fetched, new, duplicate, error_message, batch_id),
    )


def _base_alert(
    source_tool: str,
    event_time: str,
    severity_normalized: str,
    severity_raw,
    asset_ip: Optional[str],
    asset_hostname: Optional[str],
    alert_type: str,
    description: Optional[str],
    raw_payload: dict,
    ingest_batch_id: str,
) -> dict:
    fingerprint = make_fingerprint(source_tool, asset_ip or "", alert_type, event_time)
    asset_id = make_asset_id(asset_ip, asset_hostname)
    return {
        "alert_id": str(uuid.uuid4()),
        "source_tool": source_tool,
        "event_time": event_time,
        "severity_normalized": severity_normalized,
        "severity_raw": str(severity_raw) if severity_raw is not None else None,
        "asset_id": asset_id,
        "asset_ip": asset_ip,
        "asset_hostname": asset_hostname,
        "alert_type": alert_type,
        "description": description,
        "raw_payload": json.dumps(raw_payload),
        "fingerprint": fingerprint,
        "ingest_batch_id": ingest_batch_id,
    }


# ---------------------------------------------------------------------------
# Wazuh - real REST connector
# ---------------------------------------------------------------------------

def fetch_wazuh_alerts(base_url: str, username: str, password: str, limit: int = 100) -> List[dict]:
    """Authenticate against Wazuh and pull recent alerts. Raises on failure."""
    import requests  # local import: only needed for the real connector

    auth_resp = requests.post(
        f"{base_url}/security/user/authenticate",
        auth=(username, password),
        verify=False,
        timeout=15,
    )
    auth_resp.raise_for_status()
    token = auth_resp.json()["data"]["token"]

    headers = {"Authorization": f"Bearer {token}"}
    alerts_resp = requests.get(
        f"{base_url}/alerts",
        params={"limit": limit, "sort": "-timestamp"},
        headers=headers,
        verify=False,
        timeout=15,
    )
    alerts_resp.raise_for_status()
    return alerts_resp.json().get("data", {}).get("affected_items", [])


def parse_wazuh_alert(raw: dict, ingest_batch_id: str) -> Optional[dict]:
    """Map one raw Wazuh alert document to the normalized schema. Returns None on failure."""
    try:
        level = int(raw.get("rule", {}).get("level", 0))
        severity_normalized = normalize_wazuh_severity(level)
        asset_ip = raw.get("agent", {}).get("ip")
        asset_hostname = raw.get("agent", {}).get("name")
        description = raw.get("rule", {}).get("description")
        groups = raw.get("rule", {}).get("groups", [])
        group_key = groups[0] if groups else "other"
        alert_type = WAZUH_GROUP_MAP.get(group_key, "other")
        event_time = raw.get("timestamp")
        if not event_time:
            return None
        return _base_alert(
            "Wazuh", event_time, severity_normalized, level, asset_ip,
            asset_hostname, alert_type, description, raw, ingest_batch_id,
        )
    except Exception:
        return None


def ingest_wazuh(cur: sqlite3.Cursor, secrets: dict, process_fn: Callable[[sqlite3.Cursor, dict], str]) -> dict:
    """Run a full Wazuh ingest batch. `secrets` is the [wazuh] section of st.secrets."""
    batch_id = start_ingest_batch(cur, "Wazuh", "manual")
    fetched = new = duplicate = 0
    try:
        base_url = secrets["base_url"]
        username = secrets["username"]
        password = secrets["password"]
        raw_alerts = fetch_wazuh_alerts(base_url, username, password)
        fetched = len(raw_alerts)
        for raw in raw_alerts:
            alert = parse_wazuh_alert(raw, batch_id)
            if alert is None:
                continue
            result = process_fn(cur, alert)
            if result == "duplicate":
                duplicate += 1
            else:
                new += 1
        finish_ingest_batch(cur, batch_id, "success", fetched, new, duplicate)
        return {"status": "success", "fetched": fetched, "new": new, "duplicate": duplicate}
    except Exception as exc:
        finish_ingest_batch(cur, batch_id, "failed", fetched, new, duplicate, str(exc))
        return {"status": "failed", "error": str(exc)}


# ---------------------------------------------------------------------------
# Suricata - real eve.json tail connector
# ---------------------------------------------------------------------------

def _load_suricata_offset(offset_path: str) -> int:
    try:
        with open(offset_path, "r", encoding="utf-8") as f:
            return json.load(f).get("offset", 0)
    except Exception:
        return 0


def _save_suricata_offset(offset_path: str, offset: int) -> None:
    try:
        with open(offset_path, "w", encoding="utf-8") as f:
            json.dump({"offset": offset}, f)
    except Exception:
        pass


def parse_suricata_line(line: str, ingest_batch_id: str) -> Optional[dict]:
    """Parse a single eve.json NDJSON line. Returns None if not an alert or malformed."""
    try:
        record = json.loads(line)
    except Exception:
        return None
    if record.get("event_type") != "alert":
        return None
    try:
        alert_block = record.get("alert", {})
        severity_level = int(alert_block.get("severity", 4))
        severity_normalized = normalize_suricata_severity(severity_level)
        asset_ip = record.get("src_ip")
        description = alert_block.get("signature")
        category = alert_block.get("category", "other")
        alert_type = SURICATA_CATEGORY_MAP.get(category, "other")
        event_time = record.get("timestamp")
        if not event_time:
            return None
        return _base_alert(
            "Suricata", event_time, severity_normalized, severity_level, asset_ip,
            None, alert_type, description, record, ingest_batch_id,
        )
    except Exception:
        return None


def ingest_suricata(
    cur: sqlite3.Cursor,
    eve_log_path: str,
    offset_path: str,
    process_fn: Callable[[sqlite3.Cursor, dict], str],
) -> dict:
    """Tail eve.json from the last saved offset, parsing only new lines."""
    batch_id = start_ingest_batch(cur, "Suricata", "manual")
    fetched = new = duplicate = 0
    try:
        if not os.path.exists(eve_log_path):
            raise FileNotFoundError(f"eve.json not found at {eve_log_path}")

        offset = _load_suricata_offset(offset_path)
        with open(eve_log_path, "r", encoding="utf-8") as f:
            f.seek(offset)
            for line in f:
                line = line.strip()
                if not line:
                    continue
                fetched += 1
                alert = parse_suricata_line(line, batch_id)
                if alert is None:
                    continue
                result = process_fn(cur, alert)
                if result == "duplicate":
                    duplicate += 1
                else:
                    new += 1
            new_offset = f.tell()
        _save_suricata_offset(offset_path, new_offset)
        finish_ingest_batch(cur, batch_id, "success", fetched, new, duplicate)
        return {"status": "success", "fetched": fetched, "new": new, "duplicate": duplicate}
    except Exception as exc:
        finish_ingest_batch(cur, batch_id, "failed", fetched, new, duplicate, str(exc))
        return {"status": "failed", "error": str(exc)}


# ---------------------------------------------------------------------------
# Mock tool parsers (LogRhythm, CrowdStrike, Tenable, Darktrace)
# ---------------------------------------------------------------------------

def parse_logrhythm_event(raw: dict, ingest_batch_id: str) -> Optional[dict]:
    try:
        risk_score = int(raw.get("riskScore", 0))
        severity_normalized = normalize_logrhythm_severity(risk_score)
        asset_ip = raw.get("srcIp")
        asset_hostname = raw.get("hostName")
        description = raw.get("message")
        event_type = raw.get("eventType", "other")
        alert_type = LOGRHYTHM_EVENTTYPE_MAP.get(event_type, "other")
        event_time = raw.get("eventDate")
        if not event_time:
            return None
        return _base_alert(
            "LogRhythm", event_time, severity_normalized, risk_score, asset_ip,
            asset_hostname, alert_type, description, raw, ingest_batch_id,
        )
    except Exception:
        return None


def parse_crowdstrike_event(raw: dict, ingest_batch_id: str) -> Optional[dict]:
    try:
        severity_raw = raw.get("severity", "Low")
        severity_normalized = normalize_string_severity(severity_raw)
        device = raw.get("device", {})
        asset_ip = device.get("local_ip")
        asset_hostname = device.get("hostname")
        description = raw.get("description")
        technique = raw.get("technique", "other")
        alert_type = CROWDSTRIKE_TECHNIQUE_MAP.get(technique, "other")
        event_time = raw.get("timestamp")
        if not event_time:
            return None
        return _base_alert(
            "CrowdStrike", event_time, severity_normalized, severity_raw, asset_ip,
            asset_hostname, alert_type, description, raw, ingest_batch_id,
        )
    except Exception:
        return None


def parse_tenable_event(raw: dict, ingest_batch_id: str) -> Optional[dict]:
    try:
        cvss = float(raw.get("cvss_base_score", 0.0))
        severity_normalized = normalize_tenable_severity(cvss)
        asset = raw.get("asset", {})
        asset_ip = asset.get("ipv4")
        asset_hostname = asset.get("hostname")
        description = raw.get("description")
        alert_type = "vuln_detected"
        event_time = raw.get("first_found")
        if not event_time:
            return None
        return _base_alert(
            "Tenable", event_time, severity_normalized, cvss, asset_ip,
            asset_hostname, alert_type, description, raw, ingest_batch_id,
        )
    except Exception:
        return None


def _darktrace_alert_type(model_name: str) -> str:
    for keyword, alert_type in DARKTRACE_MODEL_KEYWORDS:
        if keyword.lower() in model_name.lower():
            return alert_type
    return "other"


def parse_darktrace_event(raw: dict, ingest_batch_id: str) -> Optional[dict]:
    try:
        score = float(raw.get("score", 0.0))
        category = raw.get("category", "Informational")
        severity_normalized = normalize_string_severity(category)
        device = raw.get("device", {})
        asset_ip = device.get("ip")
        asset_hostname = device.get("hostname")
        model_name = raw.get("model", {}).get("name", "")
        description = model_name
        alert_type = _darktrace_alert_type(model_name)
        event_time = raw.get("time")
        if not event_time:
            return None
        return _base_alert(
            "Darktrace", event_time, severity_normalized, score, asset_ip,
            asset_hostname, alert_type, description, raw, ingest_batch_id,
        )
    except Exception:
        return None


def ingest_mock_batch(
    cur: sqlite3.Cursor,
    source_tool: str,
    raw_events: Iterable[dict],
    parser: Callable[[dict, str], Optional[dict]],
    process_fn: Callable[[sqlite3.Cursor, dict], str],
    ingest_mode: str = "synthetic",
) -> dict:
    """Generic runner for the 4 mocked tools - parses a list of raw events through `parser`."""
    batch_id = start_ingest_batch(cur, source_tool, ingest_mode)
    fetched = new = duplicate = 0
    try:
        raw_list = list(raw_events)
        fetched = len(raw_list)
        for raw in raw_list:
            alert = parser(raw, batch_id)
            if alert is None:
                continue
            result = process_fn(cur, alert)
            if result == "duplicate":
                duplicate += 1
            else:
                new += 1
        finish_ingest_batch(cur, batch_id, "success", fetched, new, duplicate)
        return {"status": "success", "fetched": fetched, "new": new, "duplicate": duplicate}
    except Exception as exc:
        finish_ingest_batch(cur, batch_id, "failed", fetched, new, duplicate, str(exc))
        return {"status": "failed", "error": str(exc)}
