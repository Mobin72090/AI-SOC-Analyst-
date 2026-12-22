# AI SOC Analyst

An AI-assisted defensive Security Operations Center prototype that combines real Windows endpoint telemetry, deterministic threat detection, incident correlation, risk prioritization, AI-assisted investigation, and controlled human-approved response.

> **Prototype Scope Notice:** This project is an authorized, local-host defensive SOC prototype. It does **not** claim 100% protection, does **not** detect every malware family, does **not** stop all cyberattacks, and is **not** a fully autonomous cybersecurity system. All containment actions default to **DRY RUN** and require explicit human analyst approval.

---

## Introduction

Modern security teams face overwhelming alert volume across endpoint logs, network sockets, process executions, and authentication events. **AI SOC Analyst** demonstrates a transparent, human-in-the-loop workflow where deterministic rules surface verifiable signals first, correlation links related events, a reproducible risk model prioritizes triage, and Google Gemini AI assists human analysts with explanations and investigation summaries.

## Problem Statement

- Analysts often spend excessive time manually triaging repetitive, ungrouped security events.
- Many AI-only demos treat LLM output as authoritative truth or lack deterministic, explainable detection logic.
- Raw endpoint telemetry (especially process command lines) frequently leaks credentials, tokens, and secrets if logged or sent to external APIs unfiltered.
- Automated response scripts without strict target validation, allowlists, or human approval risk disrupting critical operating system processes.

## Proposed Solution

1. Collect minimal, privacy-redacted security metadata from the local Windows host (`REAL_ENDPOINT` mode) or stream a labeled 7-stage synthetic attack scenario (`SIMULATION` mode).
2. Normalize and redact every event before persistence, WebSocket streaming, UI rendering, or AI requests.
3. Evaluate events deterministically against 12 transparent rules without inflating threat counts on benign baseline activity.
4. Correlate related events only when verifiable relationships exist (hostname, username, source IP, process, and 30-minute time window).
5. Score risk reproducibly from 0 to 100 with confidence weighting, diminishing returns, and zero double-counting.
6. Provide optional Gemini AI-assisted triage, correlation, and investigation with strict JSON validation, explicit `ai_generated` labeling, and safe offline fallbacks.
7. Gate containment behind **DRY RUN by default**, strict target validation, critical process allowlists, explicit human approval, AI-caller blocking, and persistent SQLite audit logging.

## Key Innovations

- **Dual Operating Modes** with explicit source labeling (`REAL_ENDPOINT` vs `SIMULATION` vs sample alert feed).
- **Centralized Privacy Redaction Pipeline** (`backend/core/privacy.py`) applied at collection, normalization, database write, and AI prompt construction.
- **Honest Collector Health Reporting** surfacing `ACTIVE`, `LIMITED_PERMISSIONS`, `UNAVAILABLE`, `DEGRADED`, or `NOT_SUPPORTED` per telemetry source.
- **Human-in-the-Loop Containment** that blocks AI/automated callers unconditionally and enforces SHA-256 pre/post verification for file quarantine.
- **Reproducible, Explainable Risk Math** avoiding duplicate counting of correlated events.

---

## Architecture Diagram

```mermaid
flowchart TD
    A["Real Windows Endpoint\n(endpoint_monitor.py)"] --> C["Privacy Redaction\n(privacy.py)"]
    B["Simulated Attack Scenario\n(live_event_generator.py)"] --> C
    C --> D["Event Normalizer\n(event_normalizer.py)"]
    D --> E["SQLite Database\n(soc_analyst.db, WAL)"]
    D --> F["Detection Engine\n(12 Rules)"]
    F --> G["Risk Engine\n(0-100, Explainable)"]
    D --> H["Incident Correlator\n(Deterministic + Optional Gemini)"]
    H --> I["AI Investigation\n(Gemini + Safe Fallback)"]
    D --> J["WebSocket Stream\n(/ws/live via Vite Proxy)"]
    G --> J
    I --> K["React + Vite SOC UI"]
    J --> K
    K --> L["Human Analyst Approval"]
    L --> M["Controlled Response Engine\n(DRY RUN Default)"]
    M --> E
```

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| **Frontend** | React 19, Vite 8 (Rolldown), Tailwind CSS 4, Recharts 3, React Router 7, Axios, Lucide Icons |
| **Backend** | Python 3.10+, FastAPI, Uvicorn, WebSockets, Pydantic, `psutil`, `python-dotenv` |
| **Database** | SQLite (WAL mode, `busy_timeout=5000`, parameterized queries) |
| **AI Integration** | Google GenAI SDK (`google-genai`), default model `gemini-3.5-flash-lite` (fallback `gemini-flash-lite-latest`) |
| **Lint / Build** | `oxlint`, `vite build` (code-split chunks) |

---

## Detailed Features

### Real Endpoint Monitoring (`backend/core/endpoint_monitor.py`)
Collects non-intrusive metadata from the local host:
- **Host Metadata**: OS type/release, hostname, username, administrator privilege flag.
- **Process Telemetry (`psutil`)**: Newly spawned PIDs, process name, executable path, and **redacted** command line. Tags PowerShell bypass/encoded launches as `POWERSHELL_ACTIVITY`.
- **Network Metadata (`psutil.net_connections`)**: Newly established outbound socket tuples (`laddr`, `raddr`, owning PID/process). Highlights non-standard notable remote ports without flagging normal HTTPS traffic.
- **File Integrity Monitoring (FIM)**: Tracks file **creation**, **SHA-256 content modification**, and **deletion** inside `FIM_WATCH` without storing file contents.
- **Windows Security Log (`4624` / `4625`)**: Logon success/failure metadata with deduplication by `RecordId`.
- **Microsoft Defender Status & Threat Events (`1116` / `1117`)**: Queries `Get-MpComputerStatus` (60s cached) and the Defender Operational Event Log with deduplication and clear permission/availability reporting.

> Does **not** collect passwords, browser history, keystrokes, private messages, screenshots, or personal document contents.

### Simulation Mode (`backend/core/live_event_generator.py`)
Streams a labeled 7-stage synthetic attack scenario (`Reconnaissance -> Initial Access -> Credential Access -> Execution -> Malware Detection -> Privilege Escalation -> Possible Compromise`) over `/ws/live` for repeatable demos and training without touching real host files.

### Detection Rules (`backend/core/detection_engine.py`)
All 12 deterministic rules return `detection_id`, `rule_name`, `title`, `severity`, `confidence`, `risk_score`, `risk_contribution`, `trigger_conditions`, `false_positive_considerations`, `event_ids`, `evidence`, `reason`, `recommended_next_step`, and `recommended_investigation_steps`:

| ID | Rule | Trigger Summary | False-Positive Notes |
| --- | --- | --- | --- |
| `DET-001` | Repeated Failed Authentication | >= 3 failed logon attempts (`LOGIN_FAILURE` / `Failed Login`) | Mistyped passwords, stale cached credentials |
| `DET-002` | Brute-Force Attack Pattern | >= 5 cumulative failed logon attempts | Automated tests, stale mail clients |
| `DET-003` | Suspicious Authentication Pattern | `SUSPICIOUS_LOGIN` or `CREDENTIAL_COMPROMISE` | Travel, VPN egress shifts |
| `DET-004` | Impossible Travel Anomaly | `IMPOSSIBLE_TRAVEL` or impossible-travel indicator | Dual VPNs, carrier NAT |
| `DET-005` | Defender Critical Threat Detection | `MALWARE_DETECTED` or malware description | Research tools, EICAR test files |
| `DET-006` | Suspicious Process Execution | `Suspicious Process`, LOLBin, temp/downloads path, suspicious flags, or High/Critical severity (ignores benign spawns) | Installers, updaters in temp folders |
| `DET-007` | Suspicious PowerShell Execution | PowerShell with `bypass`, `-enc`, `hidden`, `downloadstring`, or `frombase64string` | Admin scripts, dev build helpers |
| `DET-008` | Privileged Account Escalation | `PRIVILEGED_ACTIVITY` or `PRIVILEGE_ESCALATION` | Approved change tickets, break-glass access |
| `DET-009` | Unusual Network Activity | `PORT_SCAN`/`NETWORK_SCAN`, notable non-standard port, >= 10 distinct remote IPs from one process, or High/Critical severity | Authorized scanners, CDNs |
| `DET-010` | File Integrity Monitoring Alert | `FILE_INTEGRITY_CHANGE`, `UNUSUAL_FILE_ACCESS`, or `MASS_FILE_ACCESS` | Planned updates, backups, FIM test files |
| `DET-011` | Multi-Event Cluster Warning | >= 4 Medium/High/Critical non-baseline events | Patching, software rollouts, simulations |
| `DET-012` | Multi-Stage Attack Chain | >= 2 distinct suspicious kill-chain stages triggered (with Execution or Impact) | Coincidental events across unrelated hosts |

### Risk Calculation (`backend/core/risk_engine.py`)
Reproducible 0–100 calculation:
- Baseline: `5`
- Unique detections weighted by severity (`Critical: 24`, `High: 15`, `Medium: 8`, `Low: 3`) × `(confidence / 100)` with diminishing returns `(1.0, 0.5, 0.25, 0.1)` per severity bucket (capped at `78`).
- Uncorrelated events **only** (events not already referenced by any detection) contribute residual weights (capped at `18`) to prevent double-counting.
- Multi-stage correlation bonus (`DET-012`): up to `+14 × (confidence / 100)`.
- Classification bands: `LOW` (0–24), `MEDIUM` (25–49), `HIGH` (50–74), `CRITICAL` (75–100).

### Incident Correlation (`backend/core/incident_correlator.py`)
- **Deterministic correlation** (`correlate_events_deterministic`): Uses Union-Find grouping only when events share an external source IP, non-generic username, host, or process **within a 30-minute window**. Excludes benign baseline events, assigns deterministic hash-based IDs to prevent duplicate incidents, and produces a human-readable `correlation_reason`.
- **Optional Gemini correlation** (`correlate_alerts`): Sends minimal redacted metadata, validates **every** returned incident against the required schema, deduplicates IDs, and falls back to deterministic correlation on errors or `demo=true`.

### Gemini AI Integration & Security
- API key stays backend-only (loaded from `.env` via `python-dotenv`, never sent to the browser).
- Only allowlisted, redacted security fields are included in prompts.
- Structured JSON responses are strictly validated (enum checks, integer clamping `0..100`, string sanitization/length caps).
- Responses carry `ai_generated: true`, `execution_allowed: false`, and a verification note distinguishing AI interpretation from verified evidence.
- Explicit request timeout (`15s`) with fast retry `[1s, 2s]` and fallback model (`gemini-flash-lite-latest`), plus graceful offline/rate-limit fallback.
- AI output can **never** trigger execution of shell commands or containment actions.

### CIA Security Posture
Computes AI-derived operational indicators for **Confidentiality**, **Integrity**, and **Availability** from the active telemetry stream (authentication anomalies, malware/FIM events, privilege activity, network anomalies). Clearly marked as prototype indicators rather than formal compliance scores.

### Controlled Defensive Response (`backend/core/response_engine.py`)
| Action | Mode | Controls |
| --- | --- | --- |
| `QUARANTINE_FILE` | Controlled Operational | Restricted to approved watch roots (`FIM_WATCH` by default); blocks `..` traversal, symlinks, directories, system paths, shell metacharacters; moves (no deletion) with pre/post **SHA-256 verification** |
| `TERMINATE_PROCESS` | Controlled Operational | Protected allowlist (`svchost.exe`, `lsass.exe`, `python.exe`, `uvicorn.exe`, `node.exe`, etc.); blocks PIDs `<= 4`, self PID, and parent PID |
| `PROPOSE_NETWORK_BLOCK` | **Recommendation Only** | Validates IP (rejects invalid/loopback/unspecified); does **not** modify OS firewall |
| `PROPOSE_ENDPOINT_ISOLATION` | **Recommendation Only** | Validates hostname format; does **not** modify network interfaces |

All actions default to **DRY RUN**, reject AI/automated initiators (`gemini`, `ai`, `llm`, `model`, `auto`, `bot`), require explicit `analyst_approval == "APPROVED"`, and log every decision (redacted) to SQLite `audit_logs`.

---

## Screenshots & Live Demonstration

Actual screenshots are intentionally omitted rather than replaced with fake images. To capture real screens locally, follow [docs/screenshots/README.md](docs/screenshots/README.md).

1. **SOC Command Center** — `docs/screenshots/01-soc-command-center.png` *(placeholder)*
2. **Endpoint Monitoring** — `docs/screenshots/02-endpoint-monitoring.png` *(placeholder)*
3. **Live Threat Detection** — `docs/screenshots/03-live-threat-detection.png` *(placeholder)*
4. **Incident Correlation** — `docs/screenshots/04-incident-correlation.png` *(placeholder)*
5. **Risk Analysis** — `docs/screenshots/05-risk-analysis.png` *(placeholder)*
6. **AI Investigation** — `docs/screenshots/06-ai-investigation.png` *(placeholder)*
7. **CIA Security Posture** — `docs/screenshots/07-cia-security-posture.png` *(placeholder)*
8. **Resolution Center** — `docs/screenshots/08-resolution-center.png` *(placeholder)*

---

## API Reference

### Health & Telemetry
- `GET /api/health` — Backend, SQLite, endpoint monitor, engines, and Gemini status
- `GET /api/endpoint/status` — Host metadata, Defender state, and per-collector `collector_status`
- `GET /api/endpoint/events` — Recent real endpoint telemetry events
- `POST /api/endpoint/mode` — Switch between `{"mode": "REAL_ENDPOINT"}` and `{"mode": "SIMULATION"}`
- `POST /api/endpoint/start` / `POST /api/endpoint/stop` — Start or stop endpoint polling
- `POST /api/live/start` / `POST /api/live/pause` / `POST /api/live/reset` / `GET /api/live/status` — Control simulation stream
- `WS /ws/live` — Real-time telemetry stream (proxied through Vite at `/ws/live` in dev)

### Events, Detections, Risk & Posture
- `GET /api/events?limit=50&offset=0&severity=&event_type=&hostname=&source=&is_real=` — Paginated SQLite query
- `GET /api/events/stats` — Aggregate event counts
- `GET /api/events/{event_id}` — Fetch single event
- `GET /api/alerts` / `GET /api/alerts/{alert_id}` — Current active + sample alerts
- `POST /api/alerts/{alert_id}/analyze?demo=false` — Gemini AI alert triage (with safe fallback)
- `GET /api/detections` — Active deterministic detections
- `GET /api/incidents` — Current incidents
- `POST /api/incidents/correlate?demo=false` — Gemini correlation with deterministic fallback
- `POST /api/incidents/{incident_id}/investigate?demo=false` — Gemini investigation with safe fallback
- `POST /api/incidents/{incident_id}/resolution-plan` — 7-stage response guidance
- `GET /api/risk-analysis` — Explainable 0–100 risk score and breakdown
- `GET /api/security-posture` — CIA triad indicators

### Controlled Response & Audit
- `GET /api/audit-log?limit=50` — Persistent SQLite audit records
- `POST /api/response/dry-run` — Simulate response action (default safe mode)
- `POST /api/response/approve` — Execute analyst-approved action (`initiated_by` checked)
- `POST /api/response/reject` — Record explicit analyst rejection

---

## Installation

### Prerequisites
- Python 3.10+
- Node.js 18+ and npm
- Windows 10/11 recommended for Windows Event Log and Defender telemetry (process/FIM/simulation also run cross-platform)

### Setup
```bash
git clone https://github.com/Mobin72090/AI-SOC-Analyst-.git
cd AI-SOC-Analyst-

# Backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt

# Frontend
cd frontend
npm install
cd ..
```

## Configuration

Copy `.env.example` to `.env` and fill in your values:

```env
GEMINI_API_KEY=your_gemini_api_key_here
GEMINI_MODEL=gemini-3.5-flash-lite
GEMINI_FALLBACK_MODEL=gemini-flash-lite-latest
OPERATING_MODE=SIMULATION
TELEMETRY_POLL_INTERVAL=5.0
CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000
# QUARANTINE_ALLOWED_ROOTS=./FIM_WATCH
# FIM_WATCH_DIRECTORY=./FIM_WATCH
# DB_FILE_PATH=./soc_analyst.db
```

### Running Locally
```bash
# Terminal 1 — Backend
.venv\Scripts\activate
python -m uvicorn backend.server:app --host 127.0.0.1 --port 8000

# Terminal 2 — Frontend
cd frontend
npm run dev
```
Open `http://localhost:3000`.

---

## Testing Instructions

All tests use synthetic events and isolated temporary databases/directories — no real malware and no destructive host actions.

```bash
# Comprehensive security audit & unit suite (no running server required)
.venv\Scripts\python.exe scratch/test_security_audit.py

# Master E2E suite (requires backend running on 127.0.0.1:8000)
.venv\Scripts\python.exe scratch/test_master_defensive_soc.py

# Phase 1 REST & WebSocket streaming test (requires backend running)
.venv\Scripts\python.exe scratch/test_phase1_real_telemetry.py

# Frontend lint and production build
cd frontend
npm run lint
npm run build
```

---

## Security Limitations

- Reading Windows Security Event Logs (`4624`/`4625`) typically requires running the backend as Administrator; without elevation, the collector reports `LIMITED_PERMISSIONS` honestly rather than failing silently.
- Network block and endpoint isolation actions are **recommendations only** and do not modify firewall rules or network adapters.
- File quarantine is intentionally restricted to approved watch directories (`FIM_WATCH` by default) to prevent accidental or malicious removal of unrelated files.
- Single-user local prototype: no built-in authentication/RBAC layer is provided for multi-user network deployment. Do not expose port `8000` directly to the internet.
- Gemini AI assessments are probabilistic and may be affected by rate limits or model availability; always verify findings against raw telemetry.
- Legacy root test scripts (`test_phase3.py`, `test_phase4.py`, `test_phase6.py`, `test_phase7.py`) use pre-refactor flat imports and are retained for historical reference.

## Privacy Considerations

- Centralized regex and key-based redaction (`backend/core/privacy.py`) strips passwords, `--password`/`-p`/`--token`/`--api-key` CLI flags, `Bearer`/`Basic` headers, URL credentials, known key prefixes (`AIza`, `ghp_`, `sk-`, `AKIA`, `AQ.`), and Base64 PowerShell `-EncodedCommand` payloads before storage, streaming, display, logging, or Gemini calls.
- Local SQLite databases (`*.db`, `*.db-wal`, `*.db-shm`), `.env`, logs, quarantine payloads, and `FIM_WATCH/*` contents are excluded in `.gitignore`.
- Gemini prompts contain only allowlisted, redacted security metadata.

## Future Improvements

- Add user authentication, RBAC, and signed analyst approval tokens for multi-analyst deployments.
- Add opt-in Windows Event Log support for PowerShell ScriptBlock Logging (`4104`) and Sysmon (`Event ID 1/3/11`).
- Implement automatic SQLite retention policies and event pruning.
- Add configurable rule thresholds via YAML/JSON and per-rule mute/suppression windows.
- Integrate with external threat intelligence feeds and optional firewall/EDR APIs behind explicit approval workflows.
- Add automated CI workflow (GitHub Actions) running `test_security_audit.py`, `oxlint`, and `vite build`.
