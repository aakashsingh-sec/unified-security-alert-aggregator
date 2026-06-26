# Unified Security Alert Aggregator

## 1. What this is

A SOC sees the same underlying incident reported independently by every tool
in the stack: a brute-force login shows up in the SIEM, the EDR, and a NIDS
sensor all within minutes of each other. Analysts end up triaging the same
event three or four times and have to remember to close it out in every
console separately. This is one of the most common sources of alert fatigue
and missed follow-through in security operations.

This project is a lightweight alert aggregation layer that sits on top of
multiple detection tools (2 live connectors - Wazuh and Suricata - plus 4
simulated integrations - LogRhythm, CrowdStrike, Tenable, and Darktrace),
normalizes every alert into one schema, deduplicates exact repeats via
SHA-256 fingerprinting, and correlates related alerts (same asset + same
alert type + within a 2-hour window) into a single incident. An analyst
resolves the incident once, and every linked alert across every tool flips
to resolved at the same time.

## Screenshots

### Incidents Dashboard
![Incidents Dashboard](screenshots/01_incidents_dashboard.png)
*6 tools monitored, 9 raw alerts correlated into 6 actionable incidents*

### Cross-Tool Incident Timeline
![Incident Timeline](screenshots/02_incident_timeline.png)
*Wazuh (severity 10), CrowdStrike (High), LogRhythm (78) all detect the
same brute force attack — correlated into one incident*

### Fix-Once-Resolve-Everywhere
![Resolved Incident](screenshots/04_resolved_incident.png)
*Marking one incident resolved cascades to all linked alerts across
all source tools simultaneously*

### Per-Asset Risk Leaderboard
![Per-Asset View](screenshots/05_per_asset_leaderboard.png)
*WIN-DBSERVER01 flagged by Tenable (vuln), Darktrace (exfil),
and Wazuh (lateral movement) simultaneously*

### Per-Tool Stats
![Per-Tool Stats](screenshots/06_per_tool_stats.png)

### Ingest Audit Log
![Ingest Log](screenshots/07_ingest_log.png)

### Resolution Workflow with Writeback
![Writeback Resolution](screenshots/08_writeback_resolution.png)
*Resolving an incident triggers automatic writeback to source tools (live
when credentials configured, simulated mode shown here) plus a manual
action checklist for tools requiring human intervention (Arctic Wolf
email, Darktrace console acknowledgment etc.)*

## 2. Architecture

```
 Wazuh API      Suricata eve.json     LogRhythm (mock)   CrowdStrike (mock)
     |                 |                     |                   |
     v                 v                     v                   v
+------------------------------------------------------------------------+
|                          ingestor.py (per-tool parsers)                 |
|   field mapping -> normalizer.py (severity, MITRE, fingerprint)         |
+------------------------------------------------------------------------+
                                  |
                                  v
                       +-------------------+
                       |  correlator.py    |
                       |  dedup -> suppress |
                       |  -> correlate      |
                       +-------------------+
                                  |
                                  v
                       +-------------------+
                       |   SQLite (db.py)  |
                       |  alerts/incidents |
                       |  assets/ingest_log |
                       |  suppressions      |
                       +-------------------+
                                  |
                                  v
                       +-------------------+
                       |   app.py          |
                       |   Streamlit UI    |
                       |  4 dashboard views |
                       +-------------------+
```

Tenable and Darktrace feed in the same way as LogRhythm and CrowdStrike -
through `mock_generator.py` payloads and dedicated parsers in `ingestor.py`.

## 3. Setup

```bash
cd C:\Users\aakas\Desktop\project2_alert_aggregator
py -3.11 -m pip install -r requirements.txt

# Optional: wire up real Wazuh / Suricata connections
copy .streamlit\secrets.toml.example .streamlit\secrets.toml
# then edit .streamlit\secrets.toml with real credentials/paths

# Seed the attack-chain demo scenario (wipes existing data and reseeds fresh)
py -3.11 generate_demo.py

# Launch the dashboard
py -3.11 -m streamlit run app.py
```

Without a `secrets.toml`, the app still runs fully on mock/demo data - the
sidebar shows a warning that Wazuh/Suricata are not configured, and the
"Load Demo Data" button works regardless.

## 4. Security notes

- **Localhost only.** `.streamlit/config.toml` binds the server to
  `localhost:8501`; it is never exposed on the network by default.
- **No hardcoded credentials.** Wazuh credentials and the Suricata log path
  are read exclusively from `st.secrets`. Only a placeholder
  `secrets.toml.example` is committed; the real `secrets.toml` is
  git-ignored.
- **Parameterized SQL everywhere.** Every query in `db.py`, `correlator.py`,
  and `app.py` uses `?` placeholders. There are zero f-string-built SQL
  statements in this codebase.
- **No DELETE statements in the live ingestion path.** Alerts and incidents
  produced by real ingests are append-only; resolution and false-positive
  marking happen through the `status` column so the dataset retains
  forensic integrity for after-the-fact review. The one exception is
  `generate_demo.py --reset`, a demo-data utility that intentionally wipes
  and reseeds synthetic data so repeated demo runs stay reproducible - it is
  not part of the production ingest/correlation pipeline.
- **SQLite hardening PRAGMAs** (`journal_mode=WAL`, `synchronous=FULL`,
  `foreign_keys=ON`, `secure_delete=ON`, `temp_store=MEMORY`) are applied on
  every connection open in `db.py`.
- **Defensive parsing.** Every per-tool parser in `ingestor.py` wraps field
  extraction in `try/except` - a single malformed record is logged and
  skipped rather than crashing the ingest batch.
- **No `unsafe_allow_html=True`** is used anywhere ingested data is rendered.
- Run `pip-audit` (or `py -3.11 -m pip install pip-audit && pip-audit`)
  periodically against `requirements.txt` to check for known CVEs in
  dependencies.

## 5. Why this exists vs. existing tools

Commercial SOAR/SIEM correlation engines solve this problem, but they are
expensive, heavyweight, and usually require the full vendor stack to get
real value. Most small and mid-size security teams either don't have a
SOAR, or have one that only ingests from a subset of their tools. This
project demonstrates the core mechanic - fingerprint-based dedup plus
time/asset-windowed correlation - in a transparent, auditable ~1,500 lines
of Python that any analyst can read end to end, extend with a new connector
in under an hour, and run entirely on a laptop with zero paid licensing.

## 6. Tech stack

- Python 3.11
- SQLite (stdlib `sqlite3`, WAL mode)
- Streamlit (dashboard UI)
- pandas (tabular data handling)
- requests (Wazuh REST API)
- Wazuh REST API (live) and Suricata `eve.json` (live, NDJSON tail with
  offset tracking); LogRhythm/CrowdStrike/Tenable/Darktrace simulated via
  schema-accurate mock payload generators

## 7. How the correlation engine works

Every incoming alert is normalized to a common schema and assigned a
SHA-256 fingerprint based on source tool + asset IP + alert type +
event hour. Exact duplicates (same fingerprint) are dropped. New alerts
are then checked against open incidents: if an open incident exists for
the same asset and alert type with a last_seen timestamp within 2 hours,
the alert is linked to that incident. Otherwise a new incident is created.
Risk scores are computed per incident (critical=10, high=5, medium=2,
low=1) and aggregated per asset, giving analysts a live risk leaderboard
sorted by actual exposure rather than alert volume.

## Bidirectional writeback

When an incident is resolved, the aggregator attempts to close or
acknowledge the alert in each source tool via their native APIs:

| Tool | Writeback method | API |
|---|---|---|
| CrowdStrike | Close detection | PATCH /incidents/entities/incidents/v1 |
| Darktrace | Acknowledge model breach | POST /acknowledge (HMAC-SHA1 signed) |
| LogRhythm | Update case to Completed | PUT /lr-case-api/cases/{id} |
| Tenable | Recast finding to Info | POST /api/v2/recast-risk-rules |
| Wazuh | N/A — alerts are immutable log entries | — |
| Suricata | N/A — passive sensor, eve.json is immutable | — |

When source tool credentials are not configured in secrets.toml,
writeback runs in **simulation mode** — showing exactly what API call
would have been made without firing it. This allows full offline
demonstration while remaining production-ready for live deployment.
To enable live writeback, add credentials for each tool to
`.streamlit/secrets.toml` (see `secrets.toml.example`).

### Why Wazuh and Suricata have no writeback

Wazuh stores alerts as immutable log entries in its indexer — there
is no "close alert" API because the log record itself is the evidence.
Resolution is tracked in the aggregator layer only. Suricata is a
passive IDS sensor that writes to eve.json — it has no management
plane or API surface at all.

## 8. Resume bullet

Built a Unified Security Alert Aggregator (Python 3.11 + Streamlit +
SQLite) that ingests alerts from 6 security tools (Wazuh, Suricata,
LogRhythm, CrowdStrike, Tenable, Darktrace), normalizes them to a
common schema with automatic MITRE ATT&CK mapping, deduplicates via
SHA-256 fingerprinting, and correlates related alerts into incidents
using a time-windowed asset-based engine — reducing 9 raw alerts to 6
actionable incidents with fix-once-resolve-everywhere resolution workflow.

## Verification checklist

1. `py -3.11 generate_demo.py` - prints an incident summary table (9
   alerts, 6 incidents), no errors.
2. `py -3.11 -m streamlit run app.py` - loads at `http://localhost:8501`.
3. Navigate all 4 views - data from the demo scenario is visible in each.
4. Resolve one incident from the Incidents Dashboard - confirm every linked
   alert in its timeline flips to `resolved`.
5. Open the Ingest Log view - confirm the demo batches appear with correct
   fetched/new/duplicate counts.
