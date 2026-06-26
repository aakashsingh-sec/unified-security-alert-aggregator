"""
mock_generator.py - Zero-dependency synthetic payload generators for the 4
mocked tools: LogRhythm, CrowdStrike, Tenable, Darktrace.

Each function returns a dict shaped exactly like the tool's real API/export
schema, so ingestor.py's parsers exercise the same field-mapping logic that
would run against a live integration.
"""

from __future__ import annotations

import random
from datetime import datetime, timezone
from typing import Optional

DEMO_ASSETS = [
    {"ip": "10.0.0.5",  "hostname": "WIN-WEBSERVER01",   "env": "production"},
    {"ip": "10.0.0.12", "hostname": "LINUX-APPSERVER02",  "env": "production"},
    {"ip": "10.0.0.45", "hostname": "WIN-DBSERVER01",     "env": "production"},
    {"ip": "10.0.1.8",  "hostname": "WIN-WORKSTATION03",  "env": "staging"},
    {"ip": "10.0.0.99", "hostname": "HONEYPOT-01",        "env": "dev"},
]

_counter = {"lr": 0, "cs": 0, "tn": 0, "dt": 0}


def _ts(dt: Optional[datetime] = None) -> str:
    dt = dt or datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_logrhythm_event(
    asset_ip: str,
    hostname: str,
    event_type: str = "Authentication Failure",
    risk_score: int = 75,
    event_dt: Optional[datetime] = None,
    message: Optional[str] = None,
) -> dict:
    _counter["lr"] += 1
    return {
        "eventId": f"LR-{_counter['lr']:04d}",
        "eventDate": _ts(event_dt),
        "eventType": event_type,
        "riskScore": risk_score,
        "srcIp": asset_ip,
        "hostName": hostname,
        "message": message or f"{event_type} detected",
        "vendor": "LogRhythm",
    }


def make_crowdstrike_event(
    asset_ip: str,
    hostname: str,
    severity: str = "High",
    tactic: str = "Credential Access",
    technique: str = "Brute Force",
    event_dt: Optional[datetime] = None,
    description: Optional[str] = None,
) -> dict:
    _counter["cs"] += 1
    return {
        "id": f"CS-{_counter['cs']:04d}",
        "timestamp": _ts(event_dt),
        "severity": severity,
        "device": {"hostname": hostname, "local_ip": asset_ip},
        "tactic": tactic,
        "technique": technique,
        "description": description or f"{technique} detected",
        "status": "new",
    }


def make_tenable_event(
    asset_ip: str,
    hostname: str,
    plugin_name: str = "Apache Multiple Vulnerabilities",
    cvss_base_score: float = 9.8,
    severity: int = 3,
    event_dt: Optional[datetime] = None,
    description: Optional[str] = None,
) -> dict:
    _counter["tn"] += 1
    return {
        "plugin_id": 10000 + _counter["tn"],
        "plugin_name": plugin_name,
        "severity": severity,
        "cvss_base_score": cvss_base_score,
        "asset": {"ipv4": asset_ip, "hostname": hostname},
        "first_found": _ts(event_dt),
        "description": description or f"{plugin_name} vulnerability detected",
    }


def make_darktrace_event(
    asset_ip: str,
    hostname: str,
    score: float = 0.92,
    category: str = "Critical",
    model_name: str = "Anomalous Connection / Possible Data Exfiltration",
    event_dt: Optional[datetime] = None,
    acknowledged: bool = False,
) -> dict:
    _counter["dt"] += 1
    return {
        "pbid": 20000 + _counter["dt"],
        "time": _ts(event_dt),
        "score": score,
        "category": category,
        "model": {"name": model_name},
        "device": {"ip": asset_ip, "hostname": hostname},
        "acknowledged": acknowledged,
    }


def random_demo_asset() -> dict:
    return random.choice(DEMO_ASSETS)
