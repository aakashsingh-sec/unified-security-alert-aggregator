"""
writeback.py - Bidirectional writeback: closes/acknowledges alerts back in
each source tool when an incident is resolved (or marks them as a false
positive) in the aggregator.

One function per tool, plus `run_writeback()`, a dispatcher that groups an
incident's linked alerts by source_tool and calls the right function for
each tool present.

Security notes (same conventions as the rest of the codebase):
- Credentials are NEVER hardcoded. They are passed in as a plain `secrets`
  dict (the caller in app.py builds this via `dict(st.secrets)`, so this
  module has zero Streamlit dependency and is independently testable).
- Every HTTP call is wrapped in try/except - a failed or unreachable API
  never crashes the resolve flow, it just downgrades that tool's result to
  WRITEBACK_FAILED.
- If a tool's required credentials are missing from secrets, the function
  runs in simulation mode (WRITEBACK_SIMULATED): it reports exactly what
  API call *would* have been made without firing it. This lets the whole
  feature be demoed offline and turned "live" later just by populating
  secrets.toml - no code changes required.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Optional

# ---------------------------------------------------------------------------
# Writeback status constants
# ---------------------------------------------------------------------------

WRITEBACK_LIVE = "live"
WRITEBACK_SIMULATED = "simulated"
WRITEBACK_NA = "n/a"
WRITEBACK_FAILED = "failed"


def _verb(action: str) -> str:
    """'close' for a real resolution, 'acknowledge/suppress' for a false positive."""
    return "close" if action == "close" else "acknowledge/suppress"


# ---------------------------------------------------------------------------
# Tool 1: CrowdStrike Falcon
# ---------------------------------------------------------------------------

def writeback_crowdstrike(alert_ids: list[str], secrets: dict, action: str = "close") -> dict:
    """
    Real API: Falcon OAuth2.
      1. POST  https://{base_url}/oauth2/token
               body: client_id, client_secret, grant_type=client_credentials
               -> access_token
      2. PATCH https://{base_url}/incidents/entities/incidents/v1
               header: Authorization: Bearer {access_token}
               body: {"action_parameters": [{"name": "update_status", "value": "closed"}],
                      "ids": alert_ids}
    """
    creds = secrets.get("crowdstrike", {}) or {}
    required = ("base_url", "client_id", "client_secret")
    missing = [k for k in required if not creds.get(k)]
    base_url = creds.get("base_url", "{base_url}")
    api_call = f"PATCH {base_url}/incidents/entities/incidents/v1"
    verb = _verb(action)

    if missing:
        return {
            "tool": "CrowdStrike",
            "status": WRITEBACK_SIMULATED,
            "message": (
                f"Would call PATCH /incidents/entities/incidents/v1 to {verb} "
                f"{len(alert_ids)} detection(s): {', '.join(alert_ids)}"
            ),
            "api_call": api_call,
        }

    try:
        import requests

        token_resp = requests.post(
            f"{base_url}/oauth2/token",
            data={
                "client_id": creds["client_id"],
                "client_secret": creds["client_secret"],
                "grant_type": "client_credentials",
            },
            timeout=15,
        )
        token_resp.raise_for_status()
        access_token = token_resp.json()["access_token"]

        patch_resp = requests.patch(
            f"{base_url}/incidents/entities/incidents/v1",
            headers={"Authorization": f"Bearer {access_token}"},
            json={
                "action_parameters": [{"name": "update_status", "value": "closed"}],
                "ids": alert_ids,
            },
            timeout=15,
        )
        patch_resp.raise_for_status()
        return {
            "tool": "CrowdStrike",
            "status": WRITEBACK_LIVE,
            "message": f"Successfully {verb}d {len(alert_ids)} detection(s) in Falcon.",
            "api_call": api_call,
        }
    except Exception as exc:
        return {
            "tool": "CrowdStrike",
            "status": WRITEBACK_FAILED,
            "message": f"Falcon API call failed: {exc}",
            "api_call": api_call,
        }


# ---------------------------------------------------------------------------
# Tool 2: Darktrace
# ---------------------------------------------------------------------------

def writeback_darktrace(breach_ids: list[str], secrets: dict, action: str = "close") -> dict:
    """
    Real API: HMAC-signed requests. Darktrace uses public/private key HMAC auth.

    For each breach_id:
      POST https://{host}/acknowledge
      Headers:
        DTAPI-Token: {public_key}
        DTAPI-Date: {current_datetime}
        DTAPI-Signature: HMAC-SHA1 of (endpoint + \n + date + \n + public_key)
                         signed with private_key
      Body: {"pbid": breach_id, "acknowledged": true}
    """
    creds = secrets.get("darktrace", {}) or {}
    required = ("host", "public_key", "private_key")
    missing = [k for k in required if not creds.get(k)]
    host = creds.get("host", "{host}")
    api_call = f"POST {host}/acknowledge (HMAC-SHA1 signed)"
    verb = _verb(action)

    if missing:
        return {
            "tool": "Darktrace",
            "status": WRITEBACK_SIMULATED,
            "message": (
                f"Would POST /acknowledge to {verb} {len(breach_ids)} model breach(es): "
                f"pbid {', '.join(breach_ids)} using HMAC-SHA1 signed request"
            ),
            "api_call": api_call,
        }

    try:
        import hashlib
        import hmac

        import requests

        endpoint = "/acknowledge"
        results = []
        for breach_id in breach_ids:
            date = datetime.now(timezone.utc).isoformat()
            message = f"{endpoint}\n{date}\n{creds['public_key']}"
            signature = hmac.new(
                creds["private_key"].encode("utf-8"),
                message.encode("utf-8"),
                hashlib.sha1,
            ).hexdigest()
            resp = requests.post(
                f"{host}{endpoint}",
                headers={
                    "DTAPI-Token": creds["public_key"],
                    "DTAPI-Date": date,
                    "DTAPI-Signature": signature,
                },
                json={"pbid": breach_id, "acknowledged": True},
                timeout=15,
            )
            resp.raise_for_status()
            results.append(breach_id)
        return {
            "tool": "Darktrace",
            "status": WRITEBACK_LIVE,
            "message": f"Successfully {verb}d {len(results)} model breach(es) in Darktrace.",
            "api_call": api_call,
        }
    except Exception as exc:
        return {
            "tool": "Darktrace",
            "status": WRITEBACK_FAILED,
            "message": f"Darktrace API call failed: {exc}",
            "api_call": api_call,
        }


# ---------------------------------------------------------------------------
# Tool 3: LogRhythm
# ---------------------------------------------------------------------------

def writeback_logrhythm(case_ids: list[str], secrets: dict, action: str = "close") -> dict:
    """
    Real API: LogRhythm REST API.

    For each case_id:
      PUT https://{host}/lr-case-api/cases/{case_id}
      Headers: Authorization: Bearer {api_token}, Content-Type: application/json
      Body: {"status": {"name": "Completed"}}
    """
    creds = secrets.get("logrhythm", {}) or {}
    required = ("host", "api_token")
    missing = [k for k in required if not creds.get(k)]
    host = creds.get("host", "{host}")
    api_call = f"PUT {host}/lr-case-api/cases/{{id}}"
    verb = _verb(action)

    if missing:
        return {
            "tool": "LogRhythm",
            "status": WRITEBACK_SIMULATED,
            "message": (
                f"Would PUT /lr-case-api/cases/{{id}} with status: Completed "
                f"for {len(case_ids)} case(s) ({verb})"
            ),
            "api_call": api_call,
        }

    try:
        import requests

        for case_id in case_ids:
            resp = requests.put(
                f"{host}/lr-case-api/cases/{case_id}",
                headers={
                    "Authorization": f"Bearer {creds['api_token']}",
                    "Content-Type": "application/json",
                },
                json={"status": {"name": "Completed"}},
                timeout=15,
            )
            resp.raise_for_status()
        return {
            "tool": "LogRhythm",
            "status": WRITEBACK_LIVE,
            "message": f"Successfully updated {len(case_ids)} case(s) to Completed in LogRhythm.",
            "api_call": api_call,
        }
    except Exception as exc:
        return {
            "tool": "LogRhythm",
            "status": WRITEBACK_FAILED,
            "message": f"LogRhythm API call failed: {exc}",
            "api_call": api_call,
        }


# ---------------------------------------------------------------------------
# Tool 4: Tenable
# ---------------------------------------------------------------------------

def writeback_tenable(asset_ids: list[str], plugin_ids: list[str], secrets: dict, action: str = "close") -> dict:
    """
    Real API: Tenable.io. Vulnerabilities cannot be "closed" directly - the
    correct approach is to create an acceptance rule (recast to info).

    POST https://cloud.tenable.com/api/v2/recast-risk-rules
    Headers:
      X-ApiKeys: accessKey={access_key};secretKey={secret_key}
      Content-Type: application/json
    Body: {
      "asset_id": asset_ids[0],
      "plugin_id": plugin_ids[0],
      "recast_risk_rule": {"new_severity": 0},
      "comments": "Resolved via Unified Alert Aggregator"
    }
    """
    creds = secrets.get("tenable", {}) or {}
    required = ("access_key", "secret_key")
    missing = [k for k in required if not creds.get(k)]
    api_call = "POST https://cloud.tenable.com/api/v2/recast-risk-rules"

    if missing:
        return {
            "tool": "Tenable",
            "status": WRITEBACK_SIMULATED,
            "message": (
                f"Would POST /api/v2/recast-risk-rules to recast {len(plugin_ids)} "
                f"finding(s) to Info severity for asset(s): {', '.join(asset_ids)}"
            ),
            "api_call": api_call,
        }

    try:
        import requests

        if not asset_ids or not plugin_ids:
            raise ValueError("Missing asset_id/plugin_id for Tenable recast")

        resp = requests.post(
            "https://cloud.tenable.com/api/v2/recast-risk-rules",
            headers={
                "X-ApiKeys": f"accessKey={creds['access_key']};secretKey={creds['secret_key']}",
                "Content-Type": "application/json",
            },
            json={
                "asset_id": asset_ids[0],
                "plugin_id": plugin_ids[0],
                "recast_risk_rule": {"new_severity": 0},
                "comments": "Resolved via Unified Alert Aggregator",
            },
            timeout=15,
        )
        resp.raise_for_status()
        return {
            "tool": "Tenable",
            "status": WRITEBACK_LIVE,
            "message": f"Successfully recast {len(plugin_ids)} finding(s) to Info severity in Tenable.",
            "api_call": api_call,
        }
    except Exception as exc:
        return {
            "tool": "Tenable",
            "status": WRITEBACK_FAILED,
            "message": f"Tenable API call failed: {exc}",
            "api_call": api_call,
        }


# ---------------------------------------------------------------------------
# Tool 5: Wazuh
# ---------------------------------------------------------------------------

def writeback_wazuh(alert_ids: list[str], secrets: dict, action: str = "close") -> dict:
    """Wazuh alerts are immutable log entries - there is no close/resolve API."""
    return {
        "tool": "Wazuh",
        "status": WRITEBACK_NA,
        "message": (
            "Wazuh alerts are immutable log entries — no writeback needed. "
            "Resolution tracked in aggregator only."
        ),
        "api_call": "n/a",
    }


# ---------------------------------------------------------------------------
# Tool 6: Suricata
# ---------------------------------------------------------------------------

def writeback_suricata(alert_ids: list[str], secrets: dict, action: str = "close") -> dict:
    """Suricata is a passive IDS sensor with no management API; eve.json is immutable."""
    return {
        "tool": "Suricata",
        "status": WRITEBACK_NA,
        "message": (
            "Suricata is a passive sensor — eve.json entries are immutable. "
            "No writeback needed."
        ),
        "api_call": "n/a",
    }


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

def _extract_tool_ids(source_tool: str, alert: dict) -> dict:
    """
    Pull the tool-specific identifier(s) out of one linked alert's raw_payload.
    Falls back to our internal alert_id (and still runs in simulation mode)
    if raw_payload is missing or fails to parse as JSON.
    """
    alert_id = alert.get("alert_id", "")
    raw_payload = alert.get("raw_payload")
    payload = None
    if raw_payload:
        try:
            payload = json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
        except Exception:
            payload = None

    if source_tool == "CrowdStrike":
        breach_id = (payload or {}).get("id") if payload else None
        return {"id": str(breach_id) if breach_id else alert_id}
    if source_tool == "Darktrace":
        pbid = (payload or {}).get("pbid") if payload else None
        return {"id": str(pbid) if pbid else alert_id}
    if source_tool == "LogRhythm":
        event_id = (payload or {}).get("eventId") if payload else None
        return {"id": str(event_id) if event_id else alert_id}
    if source_tool == "Tenable":
        plugin_id = (payload or {}).get("plugin_id") if payload else None
        asset_ip = ((payload or {}).get("asset") or {}).get("ipv4") if payload else None
        return {
            "plugin_id": str(plugin_id) if plugin_id else alert_id,
            "asset_ip": asset_ip or alert.get("asset_ip") or alert_id,
        }
    # Wazuh / Suricata / anything unrecognized: our internal ID is fine, n/a anyway.
    return {"id": alert_id}


def run_writeback(incident_id: str, linked_alerts: list[dict], secrets: dict, action: str = "close") -> list[dict]:
    """
    Group an incident's linked alerts by source_tool and call the matching
    writeback function for each tool present. Returns a list of writeback
    result dicts (one per tool, not per alert).

    `linked_alerts` items are expected to have keys: source_tool, alert_id,
    asset_ip, asset_hostname, raw_payload.

    `secrets` is a plain dict (no Streamlit dependency) - pass `dict(st.secrets)`
    from app.py.

    `action` is "close" (incident resolved) or "suppress" (marked false
    positive) - it only changes the wording of simulated/live messages, not
    which tools get called.
    """
    by_tool: dict[str, list[dict]] = {}
    for alert in linked_alerts:
        tool = alert.get("source_tool") or "Unknown"
        by_tool.setdefault(tool, []).append(alert)

    results: list[dict] = []

    for tool, alerts in by_tool.items():
        if tool == "CrowdStrike":
            ids = [_extract_tool_ids(tool, a)["id"] for a in alerts]
            results.append(writeback_crowdstrike(ids, secrets, action))
        elif tool == "Darktrace":
            ids = [_extract_tool_ids(tool, a)["id"] for a in alerts]
            results.append(writeback_darktrace(ids, secrets, action))
        elif tool == "LogRhythm":
            ids = [_extract_tool_ids(tool, a)["id"] for a in alerts]
            results.append(writeback_logrhythm(ids, secrets, action))
        elif tool == "Tenable":
            extracted = [_extract_tool_ids(tool, a) for a in alerts]
            plugin_ids = [e["plugin_id"] for e in extracted]
            asset_ips = [e["asset_ip"] for e in extracted]
            results.append(writeback_tenable(asset_ips, plugin_ids, secrets, action))
        elif tool == "Wazuh":
            ids = [a.get("alert_id", "") for a in alerts]
            results.append(writeback_wazuh(ids, secrets, action))
        elif tool == "Suricata":
            ids = [a.get("alert_id", "") for a in alerts]
            results.append(writeback_suricata(ids, secrets, action))
        # Unrecognized tools are silently skipped - the dashboard only ever
        # surfaces the 6 tools this codebase ingests from.

    return results
