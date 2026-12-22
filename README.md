# AI SOC Analyst — Real-World Defensive SOC Platform

An enterprise-grade, AI-assisted defensive Security Operations Center (SOC) platform powered by React, FastAPI, SQLite, and Google Gemini AI. Supports both real-time local Windows endpoint monitoring and simulated multi-stage attack scenarios with zero-tearing WebSocket streaming, deterministic threat detection, transparent risk scoring, AI investigation, controlled defensive response, and persistent audit logging.

> [!NOTE]
> **Defensive Scope & Disclaimer**: This system is designed exclusively for authorized defensive monitoring of local endpoint telemetry. It detects supported security threats, provides AI-assisted investigation, and implements controlled containment actions that default to **DRY RUN** and require explicit human analyst approval. It does not scan external systems or claim 100% threat prevention.

---

## Architecture & System Overview

```
REAL WINDOWS ENDPOINT          SIMULATED SCENARIO
       │                                │
       ▼                                ▼
ENDPOINT MONITOR                LIVE GENERATOR
       │                                │
       └──────────────┬─────────────────┘
                      ▼
               EVENT NORMALIZER
                      │
                      ▼
           SQLITE SECURITY DATABASE (soc_analyst.db)
                      │
                      ▼
               DETECTION ENGINE (12 Deterministic Rules)
                      │
                      ▼
             INCIDENT CORRELATION & RISK ENGINE
                      │
                      ▼
             GEMINI AI SOC TRIAGE & INVESTIGATION
                      │
                      ▼
            CIA POSTURE & RESOLUTION PLANNER
                      │
                      ▼
            HUMAN ANALYST APPROVAL CONTROL
                      │
                      ▼
           CONTROLLED DEFENSIVE CONTAINMENT
                      │
                      ▼
            PERSISTENT AUDIT TRAIL
```

---

## Key Features

### 1. Dual Operating Modes
- **🟡 SIMULATION MODE**: Streams predefined 7-stage attack progressions (Reconnaissance $\rightarrow$ Initial Access $\rightarrow$ Credential Access $\rightarrow$ Execution $\rightarrow$ Malware Detection $\rightarrow$ Privilege Escalation $\rightarrow$ Possible Compromise).
- **🟢 REAL ENDPOINT MODE**: Collects live defensive telemetry from the local host computer using least-privilege APIs.

### 2. Real Local Endpoint Telemetry (`backend/core/endpoint_monitor.py`)
- Host metadata: OS version, release, hostname, current user context, administrator privilege state.
- Process spawn telemetry (`psutil`): PID, process name, executable path, command line parameters.
- Active network connections (`psutil.net_connections`): Established local and remote socket metadata.
- Windows Defender status: Real-Time Protection and Antivirus status via PowerShell `Get-MpComputerStatus`.
- Windows Security Event Logs: Logon success (4624) and logon failure (4625) events.
- File Integrity Monitoring (FIM): Cryptographic hash and timestamp change tracking within `./FIM_WATCH`.

### 3. Canonical Event Normalization (`backend/core/event_normalizer.py`)
- Standardizes all raw events into a 19-field schema (`id`, `timestamp`, `event_type`, `source`, `severity`, `hostname`, `username`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `process_name`, `process_id`, `file_path`, `description`, `evidence`, `ingestion_time`, `is_real`, `is_simulated`).

### 4. SQLite Data Persistence (`backend/core/database.py`)
- SQLite database (`soc_analyst.db`) with WAL mode.
- Stores `security_events`, `incidents`, `incident_events`, and `audit_logs` across application restarts.
- Indexed by `timestamp`, `event_type`, `severity`, `hostname`, `source`, `is_real`.

### 5. Deterministic Threat Detection Engine (`backend/core/detection_engine.py`)
- Evaluates telemetry against 12 transparent detection rules:
  1. Repeated Failed Authentication (`DET-001`)
  2. High-Velocity Brute-Force Pattern (`DET-002`)
  3. Suspicious Authentication / Anomaly (`DET-003`)
  4. Impossible Login Pattern / Geographically Distant Travel (`DET-004`)
  5. Microsoft Defender Critical Threat Detection (`DET-005`)
  6. Suspicious Executable Process Activity (`DET-006`)
  7. Suspicious PowerShell Policy Bypass Execution (`DET-007`)
  8. Privileged Account Elevation (`DET-008`)
  9. Outbound Network Socket Anomaly / Port Scan (`DET-009`)
  10. File Integrity Monitoring Alert (`DET-010`)
  11. Multi-Event Time Window Cluster (`DET-011`)
  12. Multi-Stage Attack Kill-Chain Sequence (`DET-012`)

### 6. Transparent Risk Engine (`backend/core/risk_engine.py`)
- Calculates a 0–100 risk score classified into `LOW` (0-24), `MEDIUM` (25-49), `HIGH` (50-74), and `CRITICAL` (75-100) with detailed mathematical explanations.

### 7. Controlled Defensive Response Engine (`backend/core/response_engine.py`)
- Supported containment actions:
  - **Quarantine File**: Moves detected malware payload to `backend/quarantine/` with SHA256 logging without file deletion or path traversal.
  - **Terminate Process**: Sends process termination after verifying against system critical allowlist (`svchost.exe`, `lsass.exe`, `python.exe`).
  - **Propose Network Block**: Generates firewall block policy recommendations for remote IPs.
  - **Propose Endpoint Isolation**: Generates VLAN isolation recommendations.
- **Safety Defaults**: All actions default to **DRY RUN** simulation and require explicit human analyst **`[ APPROVE ]`** or **`[ REJECT ]`** authorization. All decisions write to `audit_logs`.

---

## Installation & Setup

### Prerequisites
- Python 3.10+ (Virtual Environment recommended)
- Node.js 18+ & npm

### Installation Steps

1. **Activate Virtual Environment & Install Backend Dependencies**:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate
   pip install -r requirements.txt
   ```

2. **Install Frontend Dependencies**:
   ```bash
   cd frontend
   npm install
   cd ..
   ```

3. **Configure Environment Variables**:
   Create a `.env` file in the root directory:
   ```env
   GEMINI_API_KEY=your_gemini_api_key_here
   GEMINI_MODEL=gemini-3.5-flash-lite
   GEMINI_FALLBACK_MODEL=gemini-flash-lite-latest
   OPERATING_MODE=SIMULATION
   TELEMETRY_POLL_INTERVAL=5.0
   CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000
   ```

---

## Running the Application

### Option A: Running Development Servers

**Terminal 1 (FastAPI Backend Server)**:
```bash
.venv\Scripts\activate
python -m uvicorn backend.server:app --host 127.0.0.1 --port 8000 --reload
```

**Terminal 2 (React Vite Frontend)**:
```bash
cd frontend
npm run dev
```

Open browser at `http://localhost:3000`.

### Option B: Running Full E2E Test Suite
```bash
.venv\Scripts\activate
python scratch/test_master_defensive_soc.py
```

---

## API Reference

### Telemetry & Operating Mode APIs
- `GET /api/endpoint/status`: Returns host OS, admin privilege status, Defender state, and polling metrics.
- `GET /api/endpoint/events`: Returns real local endpoint telemetry events.
- `POST /api/endpoint/mode`: Toggle between `{"mode": "REAL_ENDPOINT"}` and `{"mode": "SIMULATION"}`.
- `POST /api/endpoint/start` / `POST /api/endpoint/stop`: Control telemetry collector state.

### Historical Events & Database APIs
- `GET /api/events?limit=50&offset=0&severity=High&is_real=true`: Paginated SQLite event query.
- `GET /api/events/stats`: Returns database count metrics (total, real, simulated, critical).
- `GET /api/events/{event_id}`: Fetch single normalized event record.

### Threat Detection & Risk APIs
- `GET /api/detections`: Returns active rule detections triggered by current telemetry stream.
- `GET /api/risk-analysis`: Returns risk distribution and overall score.
- `GET /api/security-posture`: Returns Confidentiality, Integrity, and Availability indicators.

### Defensive Response & Audit APIs
- `GET /api/audit-log`: Returns persistent audit trail records.
- `POST /api/response/dry-run`: Execute safe dry-run response simulation.
- `POST /api/response/approve`: Execute analyst-approved defensive response action.
- `POST /api/response/reject`: Record analyst rejection of proposed response action.

---

## Privacy & Data Minimization
- The local endpoint monitor collects non-intrusive security metadata only.
- Does **NOT** collect passwords, browser history, personal document contents, keystrokes, screenshots, or private messages.
- Gemini API key remains backend-only and is never exposed to frontend JavaScript or client-side bundles.
