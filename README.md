# OilRig IR Agent — Automated Incident Response for APT Detection

An autonomous incident response system that detects, triages, and responds to OilRig/APT34 intrusion activity in real time. The agent ingests Wazuh SIEM alerts, enriches them with endpoint and network context from Suricata, maps findings to the MITRE ATT&CK framework, and can execute containment actions — all through a deterministic LangGraph pipeline with full auditability.

## Objective

Build an automated incident response pipeline that processes security alerts end-to-end: from raw Wazuh alert ingestion through contextual enrichment, ATT&CK-based triage, automated containment decisions, and structured report generation. The system is designed against a realistic OilRig/APT34 attack simulation based on the DFIR Report's ["Collect, Exfiltrate, Sleep, Repeat"](https://thedfirreport.com/2023/02/06/collect-exfiltrate-sleep-repeat/) analysis.

## Architecture

The pipeline is a **LangGraph state machine** with explicit conditional routing — not free-form autonomous execution. Every transition is deterministic and auditable.

```
Wazuh Alert Poll (configurable interval)
    │
    ▼
Pre-filter by hunting rule IDs (no LLM)
    │
    ▼
┌─────────────────────────────────────────────┐
│              IR Pipeline                     │
│                                              │
│  Ingestion (Fast LLM)                        │
│    → Extract host, severity, escalation      │
│    │                                         │
│    ├─ escalate=False → Reporting             │
│    └─ escalate=True  ↓                       │
│                                              │
│  Enrichment (Mid LLM)                        │
│    → Wazuh host history + Suricata network   │
│    → Build timeline + kill-chain phase       │
│    │                                         │
│    ▼                                         │
│  Triage (Heavy LLM)                          │
│    → ATT&CK mapping + confidence scoring     │
│    │                                         │
│    ├─ confirmed + severe → Response          │
│    └─ otherwise → Reporting                  │
│                                              │
│  Response (Heavy LLM)                        │
│    → isolate_network | kill_process | observe │
│    → Pre-action audit log mandatory          │
│    │                                         │
│    ▼                                         │
│  Reporting (Mid LLM)                         │
│    → JSON + Markdown hunt reports            │
└─────────────────────────────────────────────┘
```

### Multi-Tier LLM Strategy

Each pipeline node uses a different LLM tier optimized for its task:

| Node | Tier | Purpose |
|------|------|---------|
| Ingestion | Fast | Quick classification and routing |
| Enrichment | Mid | Context stitching and timeline building |
| Triage | Heavy | High-confidence ATT&CK mapping with deep reasoning |
| Response | Heavy | Containment decision-making |
| Reporting | Mid | Structured report generation |

All model IDs are loaded from environment variables with fallback chains per tier.

## How It Works

### Alert Processing

1. Polls the Wazuh Indexer API at a configurable interval
2. Filters alerts against `config/hunting_rules.yaml` (27 rule IDs covering process creation, file operations, registry changes, network activity, and Suricata correlations)
3. Processes only new alerts since last checkpoint — no historical backfill on startup
4. Each matching alert triggers one complete pipeline run

### Enrichment Sources

- **Wazuh Indexer API** — Last 50 alerts for the affected host
- **Suricata EVE JSON** — Network-level corroboration (tail/seek strategy for large log files)
- **Threat Intelligence** — OilRig/APT34 kill chain context injected as system prompt during triage

### Safety Guarantees

- **Deterministic routing** — No hidden delegation; only declared graph edges
- **Dry-run mode** — `DRY_RUN=true` logs containment commands without executing them
- **Pre-action logging** — Response agent writes `reports/response_<ts>.json` before any containment
- **Command guarding** — Containment is template-based `nft` rules; no raw LLM command execution
- **Error isolation** — Node exceptions are captured into state; flow reaches reporting when possible

### Live Dashboard

A real-time web dashboard visualizes the pipeline as it runs:

- Pipeline stage indicators with active agent highlighting
- Live SSE event feed showing agent reasoning, tool calls, and results
- ATT&CK technique hit chart across runs
- Recent pipeline runs table with containment status

## Getting Started

### Prerequisites

- Python 3.11+ with venv
- Wazuh SIEM with Indexer API access
- Suricata IDS with EVE JSON logging
- nftables on the gateway for network containment
- LLM API keys (OpenRouter, Google AI, or compatible providers)

### Setup

```bash
git clone https://github.com/<your-username>/oilrig-ir-agent.git
cd oilrig-ir-agent
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

cp config/.env.example config/.env
# Fill in API keys, Wazuh credentials, and containment config
```

### Configuration

Key environment variables:

| Variable | Purpose |
|----------|---------|
| `DRY_RUN` | Enable/disable live containment (default: `true`) |
| `POLL_INTERVAL_SECONDS` | Alert polling frequency |
| `WAZUH_INDEXER_*` | Wazuh Indexer API connection |
| `FAST_MODEL_*` / `MID_MODEL_*` / `HEAVY_MODEL_*` | LLM routing per tier |
| `NFT_FAMILY` / `NFT_TABLE` | nftables containment config |
| `LANGFUSE_*` | Observability (optional) |

### Run

```bash
source venv/bin/activate
python main.py
```

The dashboard starts automatically at `http://localhost:5000`.

## Output

Each pipeline run generates structured reports:

```
reports/
  hunt_<timestamp>_<host>.json    # Machine-readable findings
  hunt_<timestamp>_<host>.md      # Human-readable report
  response_<timestamp>.json       # Pre-action audit trail (if containment triggered)
```

Reports include: confirmed/unconfirmed status, confidence score, severity rating, identified MITRE ATT&CK techniques, kill-chain phase mapping, enrichment timeline, and containment actions taken.

## Project Structure

```
oilrig-ir-agent/
├── main.py                      # Entry point — poll loop + dashboard thread
├── telemetry.py                 # Langfuse observability setup
├── requirements.txt             # Dependencies
├── config/
│   ├── .env.example             # Environment variable template
│   └── hunting_rules.yaml       # Wazuh rule IDs to monitor
├── info/
│   └── context.md               # OilRig/APT34 threat intelligence (triage prompt)
├── pipeline/
│   ├── graph.py                 # LangGraph state machine definition
│   ├── nodes.py                 # Pipeline node implementations
│   └── state.py                 # IRState shared state contract
├── tools/
│   ├── wazuh_api.py             # Wazuh Manager + Indexer API client
│   ├── suricata_query.py        # Suricata EVE JSON parser
│   ├── ssh_executor.py          # nftables containment execution
│   ├── llm_client.py            # Multi-tier LLM routing with fallbacks
│   └── report_writer.py         # JSON + Markdown report generation
├── dashboard/
│   ├── app.py                   # Flask web server + SSE
│   ├── events.py                # Thread-safe event bus
│   ├── run_dashboard.py         # Standalone dashboard launcher
│   ├── static/
│   │   ├── app.js               # Dashboard client logic
│   │   └── style.css            # Dashboard styles
│   └── templates/
│       └── index.html           # Dashboard UI
└── tests/
    └── sample_alerts/           # Wazuh alert fixtures for testing
```

## Tech Stack

- **Pipeline Orchestration:** LangGraph (deterministic state machine)
- **SIEM Integration:** Wazuh Manager API + Wazuh Indexer API
- **Network Detection:** Suricata IDS (EVE JSON)
- **Containment:** nftables (template-based, not LLM-generated commands)
- **LLM Providers:** OpenRouter, Google AI (multi-tier with fallback chains)
- **Observability:** Langfuse (optional, self-hosted)
- **Dashboard:** Flask + Server-Sent Events + Chart.js

## ATT&CK Coverage

The system monitors and responds to the full OilRig/APT34 kill chain:

| Phase | Techniques |
|-------|-----------|
| Initial Access | T1204.002 (User Execution: Malicious File) |
| Execution | T1059.001 (PowerShell), T1059.005 (Visual Basic) |
| Persistence | T1053.005 (Scheduled Task), T1547.001 (Registry Run Keys) |
| Discovery | T1082, T1057, T1087, T1069, T1033, T1016, T1124 |
| Collection | T1056.001 (Keylogging), T1113 (Screen Capture) |
| C2 | T1071.001 (Web Protocol), T1571 (Non-Standard Port) |
| Exfiltration | T1041 (Over C2 Channel), T1560.001 (Archive) |
| Defense Evasion | T1070.004 (File Deletion), T1036 (Masquerading) |

## References

- DFIR Report: ["Collect, Exfiltrate, Sleep, Repeat"](https://thedfirreport.com/2023/02/06/collect-exfiltrate-sleep-repeat/) (2023-02-06)
- [MITRE ATT&CK — OilRig](https://attack.mitre.org/groups/G0049/)
- [LangGraph Documentation](https://langchain-ai.github.io/langgraph/)
- [Wazuh REST API Reference](https://documentation.wazuh.com/current/user-manual/api/reference.html)
