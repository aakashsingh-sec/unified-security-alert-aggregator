"""
app.py - Streamlit dashboard for the Unified Security Alert Aggregator.

Four views: Incidents Dashboard, Per-Asset, Per-Tool Stats, Ingest Log.
Sidebar: navigation, last-ingest-per-tool, Run Ingest, Load Demo Data.

Security notes:
- Never calls st.markdown(..., unsafe_allow_html=True) on ingested data.
- All DB access goes through db.py / correlator.py, which use parameterized
  queries exclusively.
- Wazuh/Suricata credentials are only ever read from st.secrets.
"""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from correlator import process_alert, resolve_incident
from db import db_cursor, init_db
from ingestor import (
    ingest_mock_batch,
    ingest_suricata,
    ingest_wazuh,
    parse_crowdstrike_event,
    parse_darktrace_event,
    parse_logrhythm_event,
    parse_tenable_event,
)
from mock_generator import (
    DEMO_ASSETS,
    make_crowdstrike_event,
    make_darktrace_event,
    make_logrhythm_event,
    make_tenable_event,
)
from writeback import run_writeback

st.set_page_config(page_title="Unified Security Alert Aggregator", layout="wide")

SEVERITY_COLORS = {
    "critical": "#d62728",
    "high": "#ff7f0e",
    "medium": "#dbb40c",
    "low": "#1f77b4",
    "info": "#7f7f7f",
}

TOOL_SHORT_NAMES = {
    "CrowdStrike": "CS",
    "LogRhythm": "LR",
    "Wazuh": "WAZ",
    "Tenable": "TEN",
    "Darktrace": "DT",
    "Suricata": "SUR",
}

# Manual steps an analyst still needs to take in each tool's own console when
# writeback ran in simulation mode (no credentials configured) or failed.
# Wazuh/Suricata have no action - their writeback is always n/a. Arctic Wolf
# is not one of our 6 ingested tools, but is included as a forward-looking
# special case: if an incident's source_tools ever contains "ArcticWolf",
# this still surfaces the right manual instruction.
MANUAL_CLOSE_INSTRUCTIONS = {
    "CrowdStrike": {
        "action": "Close detection in Falcon console",
        "steps": "Falcon Console → Incidents → find by asset/time → set Status to Closed",
        "url": "https://falcon.crowdstrike.com/incidents",
    },
    "LogRhythm": {
        "action": "Update case to Completed",
        "steps": "LogRhythm SIEM → Cases → find case → set Status to Completed",
        "url": None,
    },
    "Darktrace": {
        "action": "Acknowledge model breach in console",
        "steps": "Darktrace console → Threat Visualizer → find breach → click Acknowledge",
        "url": None,
    },
    "Tenable": {
        "action": "Recast or accept finding",
        "steps": "Tenable.io → Findings → find by asset/plugin → Accept Risk or create recast rule",
        "url": "https://cloud.tenable.com",
    },
    "Wazuh": {
        "action": None,  # immutable, nothing to do
        "steps": None,
        "url": None,
    },
    "Suricata": {
        "action": None,  # passive sensor, nothing to do
        "steps": None,
        "url": None,
    },
    "Arctic Wolf": {
        "action": "Email Arctic Wolf SOC to close ticket",
        "steps": (
            "Send email to your Arctic Wolf SOC contact with incident reference, "
            "asset name, and resolution notes. They will close the ticket on their end."
        ),
        "url": None,
    },
}


def render_writeback_results(writeback_results: list[dict], source_tools_csv: str = "") -> None:
    """Show the per-tool writeback outcome panel, then a manual-actions-required
    panel for anything that ran in simulation mode, failed, or has no API."""
    st.markdown("**Writeback results:**")
    for result in writeback_results:
        if result["status"] == "live":
            icon = "✅"
        elif result["status"] == "simulated":
            icon = "⚙️"
        elif result["status"] == "n/a":
            icon = "➖"
        else:
            icon = "❌"

        st.markdown(
            f"{icon} **{result['tool']}** "
            f"({result['status'].upper()}) — {result['message']}"
        )
        if result["status"] == "simulated":
            st.caption(f"API call: {result['api_call']}")

    manual_items = []
    for result in writeback_results:
        tool = result["tool"]
        instructions = MANUAL_CLOSE_INSTRUCTIONS.get(tool, {})
        if result["status"] in ("simulated", "failed") and instructions.get("action"):
            manual_items.append((tool, instructions))

    # Arctic Wolf isn't one of our 6 ingested tools and never appears in
    # writeback_results, but if it shows up in this incident's source_tools
    # field, always remind the analyst it needs a manual SOC email regardless.
    if "ArcticWolf" in source_tools_csv:
        manual_items.append(("Arctic Wolf", MANUAL_CLOSE_INSTRUCTIONS["Arctic Wolf"]))

    if manual_items:
        st.markdown("**Manual actions required:**")
        for tool, instructions in manual_items:
            st.warning(f"⚠️ {tool} — {instructions['action']}\n\n{instructions['steps']}")


def shorten_source_tools(source_tools_csv: str) -> str:
    """Map a comma-separated source_tools string to its short-name equivalent."""
    tools = [t.strip() for t in source_tools_csv.split(",") if t.strip()]
    return ", ".join(TOOL_SHORT_NAMES.get(t, t) for t in tools)


def format_hours(h: float) -> str:
    """Render a fractional-hours float as a human-readable 'Xm' / 'Xh Ym' string."""
    if h < 1:
        mins = int(h * 60)
        return f"{mins}m" if mins > 0 else "< 1m"
    hours = int(h)
    minutes = int((h - hours) * 60)
    return f"{hours}h {minutes}m"

OFFSET_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "suricata_offset.json")

init_db()


# ---------------------------------------------------------------------------
# Data access helpers (all parameterized)
# ---------------------------------------------------------------------------

def df_query(sql: str, params: tuple = ()) -> pd.DataFrame:
    with db_cursor() as cur:
        cur.execute(sql, params)
        rows = cur.fetchall()
        cols = [d[0] for d in cur.description] if cur.description else []
    return pd.DataFrame([dict(r) for r in rows], columns=cols)


def get_stat_counts() -> dict:
    tools = df_query("SELECT DISTINCT source_tool FROM alerts")
    raw_alerts = df_query("SELECT COUNT(*) AS c FROM alerts")
    open_incidents = df_query("SELECT COUNT(*) AS c FROM incidents WHERE status = 'open'")
    mttr = df_query(
        """
        SELECT AVG(
            (julianday(COALESCE(resolved_at, ?)) - julianday(created_at)) * 24.0
        ) AS avg_hours
        FROM incidents
        """,
        (datetime.now(timezone.utc).isoformat(),),
    )
    avg_hours = mttr["avg_hours"].iloc[0] if not mttr.empty and mttr["avg_hours"].iloc[0] is not None else 0.0
    return {
        "tools": len(tools),
        "raw_alerts": int(raw_alerts["c"].iloc[0]) if not raw_alerts.empty else 0,
        "open_incidents": int(open_incidents["c"].iloc[0]) if not open_incidents.empty else 0,
        "avg_hours_open": format_hours(float(avg_hours)),
    }


def severity_badge(sev: str) -> str:
    color = SEVERITY_COLORS.get(sev, "#7f7f7f")
    return f"●  {sev.upper()}" if not color else f"{sev.upper()}"


# ---------------------------------------------------------------------------
# Ingest actions
# ---------------------------------------------------------------------------

def run_mock_ingest() -> list[str]:
    """Generate one fresh batch of synthetic events per mocked tool and ingest them."""
    log_lines = []
    now = datetime.now(timezone.utc)
    web = DEMO_ASSETS[0]
    db_asset = DEMO_ASSETS[2]
    ws = DEMO_ASSETS[3]

    with db_cursor() as cur:
        lr_events = [make_logrhythm_event(web["ip"], web["hostname"], event_dt=now)]
        r = ingest_mock_batch(cur, "LogRhythm", lr_events, parse_logrhythm_event, process_alert)
        log_lines.append(f"LogRhythm: {r}")

        cs_events = [make_crowdstrike_event(web["ip"], web["hostname"], event_dt=now)]
        r = ingest_mock_batch(cur, "CrowdStrike", cs_events, parse_crowdstrike_event, process_alert)
        log_lines.append(f"CrowdStrike: {r}")

        tn_events = [make_tenable_event(db_asset["ip"], db_asset["hostname"], event_dt=now)]
        r = ingest_mock_batch(cur, "Tenable", tn_events, parse_tenable_event, process_alert)
        log_lines.append(f"Tenable: {r}")

        dt_events = [make_darktrace_event(db_asset["ip"], db_asset["hostname"], event_dt=now)]
        r = ingest_mock_batch(cur, "Darktrace", dt_events, parse_darktrace_event, process_alert)
        log_lines.append(f"Darktrace: {r}")

    return log_lines


def run_wazuh_ingest() -> dict:
    if "wazuh" not in st.secrets:
        return {"status": "skipped", "reason": "No [wazuh] section in secrets.toml"}
    with db_cursor() as cur:
        return ingest_wazuh(cur, st.secrets["wazuh"], process_alert)


def run_suricata_ingest() -> dict:
    if "suricata" not in st.secrets:
        return {"status": "skipped", "reason": "No [suricata] section in secrets.toml"}
    eve_path = st.secrets["suricata"]["eve_log_path"]
    with db_cursor() as cur:
        return ingest_suricata(cur, eve_path, OFFSET_PATH, process_alert)


def run_demo_generation() -> str:
    """Shell out to generate_demo.py so the exact attack-chain scenario is seeded."""
    script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "generate_demo.py")
    result = subprocess.run(
        [sys.executable, script_path], capture_output=True, text=True, timeout=60
    )
    return result.stdout + ("\n" + result.stderr if result.returncode != 0 else "")


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

st.sidebar.title("Alert Aggregator")

view = st.sidebar.radio(
    "View",
    ["Incidents Dashboard", "Per-Asset", "Per-Tool Stats", "Ingest Log"],
    index=0,
)

st.sidebar.markdown("---")
st.sidebar.subheader("Last ingest per tool")
last_ingest_df = df_query(
    """
    SELECT source_tool, MAX(completed_at) AS last_completed, status
    FROM ingest_log
    GROUP BY source_tool
    """
)
if last_ingest_df.empty:
    st.sidebar.caption("No ingests yet.")
else:
    for _, row in last_ingest_df.iterrows():
        st.sidebar.caption(f"{row['source_tool']}: {row['last_completed'] or 'never'}")

st.sidebar.markdown("---")

if "wazuh" not in st.secrets:
    st.sidebar.warning("Wazuh credentials missing - running on mock/demo data only.")
if "suricata" not in st.secrets:
    st.sidebar.warning("Suricata eve.json path missing - running on mock/demo data only.")

if st.sidebar.button("Run Ingest", use_container_width=True):
    with st.spinner("Running ingest across all connected tools..."):
        wazuh_result = run_wazuh_ingest()
        suricata_result = run_suricata_ingest()
        mock_logs = run_mock_ingest()
    st.sidebar.success("Ingest complete.")
    with st.sidebar.expander("Ingest details"):
        st.write("Wazuh:", wazuh_result)
        st.write("Suricata:", suricata_result)
        for line in mock_logs:
            st.write(line)
    st.rerun()

if st.sidebar.button("Load Demo Data", use_container_width=True):
    with st.spinner("Seeding attack-chain demo scenario..."):
        output = run_demo_generation()
    st.sidebar.success("Demo data loaded.")
    with st.sidebar.expander("Demo generation output"):
        st.text(output)
    st.rerun()


# ---------------------------------------------------------------------------
# View 1: Incidents Dashboard
# ---------------------------------------------------------------------------

def view_incidents_dashboard() -> None:
    st.title("Incidents Dashboard")

    if "writeback_results" not in st.session_state:
        st.session_state.writeback_results = {}
    if "last_resolved_incident" not in st.session_state:
        st.session_state.last_resolved_incident = None

    stats = get_stat_counts()
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Tools Monitored", stats["tools"])
    c2.metric("Raw Alerts", stats["raw_alerts"])
    c3.metric("Open Incidents", stats["open_incidents"])
    c4.metric("Avg Hours Open (MTTR)", stats["avg_hours_open"])

    st.markdown("---")

    default_status = st.session_state.get("status_filter_default", "open")
    status_filter = st.selectbox(
        "Status filter",
        ["open", "resolved", "false_positive", "all"],
        index=["open", "resolved", "false_positive", "all"].index(default_status),
    )
    # Reset after reading so next page load defaults to "open" again
    st.session_state.status_filter_default = status_filter
    if status_filter == "all":
        incidents = df_query(
            """
            SELECT i.*, a.hostname, a.ip_address
            FROM incidents i
            LEFT JOIN assets a ON a.asset_id = i.asset_id
            ORDER BY
              CASE i.severity_normalized
                WHEN 'critical' THEN 1
                WHEN 'high' THEN 2
                WHEN 'medium' THEN 3
                WHEN 'low' THEN 4
                ELSE 5
              END ASC,
              i.risk_score DESC,
              i.first_seen ASC
            """
        )
    else:
        incidents = df_query(
            """
            SELECT i.*, a.hostname, a.ip_address
            FROM incidents i
            LEFT JOIN assets a ON a.asset_id = i.asset_id
            WHERE i.status = ?
            ORDER BY
              CASE i.severity_normalized
                WHEN 'critical' THEN 1
                WHEN 'high' THEN 2
                WHEN 'medium' THEN 3
                WHEN 'low' THEN 4
                ELSE 5
              END ASC,
              i.risk_score DESC,
              i.first_seen ASC
            """,
            (status_filter,),
        )

    if incidents.empty:
        st.info("No incidents match this filter. Use 'Load Demo Data' in the sidebar to seed a scenario.")
        return

    now = datetime.now(timezone.utc)

    display_rows = []
    for _, row in incidents.iterrows():
        try:
            first_seen_dt = datetime.fromisoformat(row["first_seen"].replace("Z", "+00:00"))
            hours_open_raw = (now - first_seen_dt).total_seconds() / 3600.0
            hours_open = format_hours(hours_open_raw)
        except Exception:
            hours_open = "-"
        mitre = f"{row['mitre_technique']} ({row['mitre_tactic']})" if row["mitre_technique"] else "-"
        display_rows.append(
            {
                "Severity": row["severity_normalized"].upper(),
                "Asset": row["hostname"] or row["asset_id"],
                "Alert Type": row["alert_type"],
                "MITRE": mitre,
                "Source Tools": shorten_source_tools(row["source_tools"]),
                "First Seen": row["first_seen"],
                "Hours Open": hours_open,
                "Alert Count": row["alert_count"],
                "Status": row["status"],
                "_incident_id": row["incident_id"],
            }
        )

    table_df = pd.DataFrame(display_rows).drop(columns=["_incident_id"])
    st.dataframe(table_df, use_container_width=True, hide_index=True)

    st.markdown("### Incident details")
    for row in display_rows:
        incident_id = row["_incident_id"]
        status = row["Status"]
        label = f"{row['Severity']} | {row['Asset']} | {row['Alert Type']} | {status}"
        with st.expander(label):
            linked_alerts = df_query(
                """
                SELECT source_tool, event_time, severity_raw, description, status
                FROM alerts
                WHERE incident_id = ?
                ORDER BY event_time ASC
                """,
                (incident_id,),
            )
            st.markdown("**Timeline of linked alerts**")
            st.dataframe(linked_alerts, use_container_width=True, hide_index=True)

            notes_row = df_query(
                "SELECT analyst_notes, resolved_at FROM incidents WHERE incident_id = ?", (incident_id,)
            )
            existing_notes = notes_row["analyst_notes"].iloc[0] if not notes_row.empty else ""
            resolved_at = notes_row["resolved_at"].iloc[0] if not notes_row.empty else None
            notes = st.text_area(
                "Analyst notes", value=existing_notes or "", key=f"notes_{incident_id}", max_chars=2000
            )

            if status == "open":
                col_a, col_b, col_c = st.columns(3)
                if col_a.button("Save notes", key=f"save_notes_{incident_id}"):
                    with db_cursor() as cur:
                        cur.execute(
                            "UPDATE incidents SET analyst_notes = ? WHERE incident_id = ?",
                            (notes, incident_id),
                        )
                    st.success("Notes saved.")
                    st.rerun()

                if col_b.button("Mark Resolved", key=f"resolve_{incident_id}"):
                    writeback_alerts = df_query(
                        """
                        SELECT alert_id, source_tool, asset_ip, asset_hostname, raw_payload
                        FROM alerts WHERE incident_id = ?
                        """,
                        (incident_id,),
                    ).to_dict("records")
                    try:
                        secrets_dict = dict(st.secrets)
                    except Exception:
                        secrets_dict = {}
                    writeback_results = run_writeback(incident_id, writeback_alerts, secrets_dict, action="close")

                    st.session_state.writeback_results[incident_id] = writeback_results
                    st.session_state.last_resolved_incident = incident_id
                    st.session_state.status_filter_default = "all"

                    with db_cursor() as cur:
                        resolve_incident(cur, incident_id, "resolved", "analyst", notes)
                    st.success("Incident and all linked alerts marked resolved.")
                    st.rerun()

                if col_c.button("Mark False Positive", key=f"fp_{incident_id}"):
                    writeback_alerts = df_query(
                        """
                        SELECT alert_id, source_tool, asset_ip, asset_hostname, raw_payload
                        FROM alerts WHERE incident_id = ?
                        """,
                        (incident_id,),
                    ).to_dict("records")
                    try:
                        secrets_dict = dict(st.secrets)
                    except Exception:
                        secrets_dict = {}
                    writeback_results = run_writeback(incident_id, writeback_alerts, secrets_dict, action="suppress")

                    st.session_state.writeback_results[incident_id] = writeback_results
                    st.session_state.last_resolved_incident = incident_id
                    st.session_state.status_filter_default = "all"

                    with db_cursor() as cur:
                        resolve_incident(cur, incident_id, "false_positive", "analyst", notes)
                    st.success("Incident and all linked alerts marked false positive.")
                    st.rerun()
            else:
                st.success(
                    f"✅ Incident {status.upper()} — "
                    f"resolved at {resolved_at or 'unknown'}"
                )
                if st.button("Save notes", key=f"save_notes_{incident_id}"):
                    with db_cursor() as cur:
                        cur.execute(
                            "UPDATE incidents SET analyst_notes = ? WHERE incident_id = ?",
                            (notes, incident_id),
                        )
                    st.success("Notes saved.")
                    st.rerun()

            if incident_id in st.session_state.writeback_results:
                render_writeback_results(
                    st.session_state.writeback_results[incident_id], row.get("Source Tools", "")
                )


# ---------------------------------------------------------------------------
# View 2: Per-Asset
# ---------------------------------------------------------------------------

def view_per_asset() -> None:
    st.title("Per-Asset Risk Leaderboard")

    assets = df_query(
        """
        SELECT asset_id, hostname, ip_address, environment, open_incident_count,
               risk_score_total, last_alert_at
        FROM assets
        ORDER BY risk_score_total DESC
        """
    )
    if assets.empty:
        st.info("No assets yet. Run an ingest or load demo data.")
        return

    display_df = assets.rename(
        columns={
            "hostname": "Hostname",
            "ip_address": "IP",
            "environment": "Environment",
            "open_incident_count": "Open Incidents",
            "risk_score_total": "Risk Score",
            "last_alert_at": "Last Alert",
        }
    ).drop(columns=["asset_id"])
    st.dataframe(display_df, use_container_width=True, hide_index=True)

    st.markdown("---")
    options = {f"{r['hostname']} ({r['ip_address']})": r["asset_id"] for _, r in assets.iterrows()}
    selected_label = st.selectbox("Inspect asset", list(options.keys()))
    selected_asset_id = options[selected_label]

    open_incidents = df_query(
        """
        SELECT alert_type, severity_normalized, alert_count,
               source_tools, risk_score, first_seen, last_seen
        FROM incidents
        WHERE asset_id = ? AND status = 'open'
        ORDER BY risk_score DESC
        """,
        (selected_asset_id,),
    )
    st.markdown(f"**Open incidents for {selected_label}**")
    if open_incidents.empty:
        st.caption("No open incidents for this asset.")
    else:
        st.dataframe(open_incidents, use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# View 3: Per-Tool Stats
# ---------------------------------------------------------------------------

def view_per_tool_stats() -> None:
    st.title("Per-Tool Stats")

    tool_stats = df_query(
        """
        SELECT
            source_tool AS tool,
            COUNT(*) AS total_alerts,
            SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_count,
            SUM(CASE WHEN status = 'resolved' THEN 1 ELSE 0 END) AS resolved_count,
            SUM(CASE WHEN status = 'false_positive' THEN 1 ELSE 0 END) AS fp_count
        FROM alerts
        GROUP BY source_tool
        ORDER BY total_alerts DESC
        """
    )
    last_ingest = df_query(
        """
        SELECT source_tool, MAX(completed_at) AS last_completed, status
        FROM ingest_log
        GROUP BY source_tool
        """
    )

    if tool_stats.empty:
        st.info("No alerts ingested yet.")
        return

    merged = tool_stats.merge(last_ingest, left_on="tool", right_on="source_tool", how="left")
    merged["fp_rate_pct"] = merged.apply(
        lambda r: round(100.0 * r["fp_count"] / r["total_alerts"], 1) if r["total_alerts"] else 0.0,
        axis=1,
    )
    display_df = merged.rename(
        columns={
            "tool": "Tool",
            "total_alerts": "Total Alerts",
            "open_count": "Open",
            "resolved_count": "Resolved",
            "fp_count": "False Positives",
            "fp_rate_pct": "FP Rate %",
            "last_completed": "Last Ingest",
            "status": "Status",
        }
    )[["Tool", "Total Alerts", "Open", "Resolved", "False Positives", "FP Rate %", "Last Ingest", "Status"]]

    st.dataframe(display_df, use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# View 4: Ingest Log
# ---------------------------------------------------------------------------

def view_ingest_log() -> None:
    st.title("Ingest Log")

    log_df = df_query(
        """
        SELECT source_tool, started_at, completed_at, alerts_fetched, alerts_new,
               alerts_duplicate, status, error_message
        FROM ingest_log
        ORDER BY started_at DESC
        """
    )
    if log_df.empty:
        st.info("No ingest runs recorded yet.")
        return

    def _duration(row) -> str:
        try:
            start = datetime.fromisoformat(row["started_at"])
            end = datetime.fromisoformat(row["completed_at"]) if row["completed_at"] else None
            if end is None:
                return "running"
            return f"{(end - start).total_seconds():.1f}s"
        except Exception:
            return "-"

    log_df["duration"] = log_df.apply(_duration, axis=1)
    display_df = log_df.rename(
        columns={
            "source_tool": "Tool",
            "started_at": "Started",
            "duration": "Duration",
            "alerts_fetched": "Fetched",
            "alerts_new": "New",
            "alerts_duplicate": "Duplicate",
            "status": "Status",
            "error_message": "Error",
        }
    )[["Tool", "Started", "Duration", "Fetched", "New", "Duplicate", "Status", "Error"]]

    st.dataframe(display_df, use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------

if view == "Incidents Dashboard":
    view_incidents_dashboard()
elif view == "Per-Asset":
    view_per_asset()
elif view == "Per-Tool Stats":
    view_per_tool_stats()
elif view == "Ingest Log":
    view_ingest_log()
