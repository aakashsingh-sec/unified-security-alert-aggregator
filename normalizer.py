"""
normalizer.py - Severity normalization, MITRE ATT&CK mapping, and fingerprinting.

Every ingest connector (real or mock) funnels its tool-specific severity scale
through one of the functions below so the rest of the pipeline only ever deals
with the canonical set: critical, high, medium, low, info.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Optional, Tuple

# ---------------------------------------------------------------------------
# MITRE ATT&CK mapping
# ---------------------------------------------------------------------------

ALERT_TYPE_TO_MITRE = {
    "brute_force":      ("T1110", "Credential Access"),
    "port_scan":        ("T1046", "Discovery"),
    "vuln_detected":    ("T1190", "Initial Access"),
    "malware":          ("T1204", "Execution"),
    "lateral_movement": ("T1021", "Lateral Movement"),
    "data_exfil":       ("T1041", "Exfiltration"),
    "recon":            ("T1595", "Reconnaissance"),
    "policy_violation": ("T1078", "Defense Evasion"),
    "other":            (None,    None),
}


def mitre_for_alert_type(alert_type: str) -> Tuple[Optional[str], Optional[str]]:
    """Return (technique, tactic) for a normalized alert_type, defaulting to 'other'."""
    return ALERT_TYPE_TO_MITRE.get(alert_type, ALERT_TYPE_TO_MITRE["other"])


# ---------------------------------------------------------------------------
# Severity normalization
# ---------------------------------------------------------------------------

def normalize_wazuh_severity(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 9:
        return "high"
    if level >= 6:
        return "medium"
    if level >= 3:
        return "low"
    return "info"


def normalize_tenable_severity(cvss: float) -> str:
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0.0:
        return "low"
    return "info"


def normalize_string_severity(s: str) -> str:
    mapping = {
        "critical": "critical", "high": "high", "medium": "medium",
        "moderate": "medium", "low": "low", "informational": "info", "info": "info",
    }
    return mapping.get(s.lower().strip(), "info")


def normalize_logrhythm_severity(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "info"


def normalize_suricata_severity(level: int) -> str:
    """Suricata alert.severity: 1=critical, 2=high, 3=medium, 4=low (anything else -> info)."""
    mapping = {1: "critical", 2: "high", 3: "medium", 4: "low"}
    return mapping.get(level, "info")


# ---------------------------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------------------------

RISK_WEIGHTS = {
    "critical": 10,
    "high": 5,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def risk_weight(severity_normalized: str) -> int:
    return RISK_WEIGHTS.get(severity_normalized, 0)


# ---------------------------------------------------------------------------
# Fingerprinting (dedup key)
# ---------------------------------------------------------------------------

def make_fingerprint(source_tool: str, asset_ip: str, alert_type: str, event_time: str) -> str:
    """
    SHA-256 fingerprint used for deduplication.
    Buckets event_time to the hour so the same underlying event reported
    multiple times within the same hour by the same tool collapses to one
    fingerprint.
    """
    try:
        dt = datetime.fromisoformat(event_time.replace("Z", "+00:00"))
        hour_bucket = dt.strftime("%Y-%m-%dT%H:00:00")
    except Exception:
        hour_bucket = event_time[:13]
    raw = f"{source_tool}|{asset_ip}|{alert_type}|{hour_bucket}"
    return hashlib.sha256(raw.encode()).hexdigest()


def make_asset_id(asset_ip: Optional[str], asset_hostname: Optional[str]) -> str:
    """
    Stable asset identifier derived from IP (preferred) or hostname.
    Using a deterministic derived id (rather than a random UUID) means the
    same physical asset always maps to the same asset_id across ingest runs.
    """
    key = (asset_ip or asset_hostname or "unknown-asset").strip().lower()
    return hashlib.sha256(key.encode()).hexdigest()[:16]
