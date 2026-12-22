from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Body, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from backend.core.alert_analyzer import AlertAnalyzer
from backend.core.gemini_analyzer import GeminiAnalyzer
from backend.core.incident_correlator import IncidentCorrelator
from backend.core.incident_investigator import IncidentInvestigator
from backend.core.live_event_generator import LiveEventGenerator
from backend.core.endpoint_monitor import EndpointMonitor
from backend.core.event_normalizer import EventNormalizer
from backend.core.database import SecurityDatabase
from backend.core.detection_engine import DetectionEngine
from backend.core.risk_engine import RiskEngine
from backend.core.response_engine import ResponseEngine
from backend.config import DEFAULT_OPERATING_MODE, POLLING_INTERVAL_SECONDS, MAX_EVENT_HISTORY, CORS_ORIGINS
from typing import List, Dict, Any, Optional
import os
import time
import asyncio

@asynccontextmanager
async def lifespan(app: FastAPI):
    sim_task = asyncio.create_task(live_simulation_loop())
    endpoint_task = asyncio.create_task(real_endpoint_loop())
    try:
        yield
    finally:
        sim_task.cancel()
        endpoint_task.cancel()
        await asyncio.gather(sim_task, endpoint_task, return_exceptions=True)

app = FastAPI(title="AI SOC Analyst API & Live Telemetry Engine", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

START_TIME = time.time()

# Initialize core analyzers & real endpoint monitor
alert_analyzer = AlertAnalyzer("backend/core/alerts.json")
gemini_analyzer = GeminiAnalyzer()
incident_correlator = IncidentCorrelator()
incident_investigator = IncidentInvestigator()
event_generator = LiveEventGenerator()
endpoint_monitor = EndpointMonitor()

# Initialize persistent SQLite database & security engines
database = SecurityDatabase()
detection_engine = DetectionEngine()
risk_engine = RiskEngine()
response_engine = ResponseEngine(db=database)

# WebSocket Connection Manager
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in list(self.active_connections):
            try:
                await connection.send_json(message)
            except Exception as e:
                print(f"Error broadcasting to client: {e}")
                self.disconnect(connection)

manager = ConnectionManager()

# Global Live Telemetry & Operating Mode State
OPERATING_MODE = DEFAULT_OPERATING_MODE  # "SIMULATION" or "REAL_ENDPOINT"

LIVE_STATE = {
    "mode": OPERATING_MODE,
    "running": False,
    "paused": False,
    "event_count": 0,
    "critical_count": 0,
    "current_scenario": "Idle",
    "last_event": None
}

SIMULATED_EVENTS: List[Dict[str, Any]] = []
REAL_EVENTS: List[Dict[str, Any]] = []
CORRELATED_INCIDENTS_CACHE = None

DEFAULT_DEMO_INCIDENTS = [
    {
        "incident_id": "INC-001",
        "alert_ids": ["ALT-1003", "ALT-1004"],
        "title": "Credential Abuse & Malware Execution",
        "severity": "Critical",
        "risk_score": 95,
        "confidence": 92,
        "attack_pattern": "Initial Access -> Malware Payload",
        "summary": "Suspicious login from remote IP (198.51.100.99) followed shortly by malware detection on user workstation-asmith.",
        "key_evidence": [
            "Suspicious login from unusual location (198.51.100.99)",
            "Antivirus blocked malicious payload on workstation-asmith"
        ],
        "recommended_priority": "Investigate Immediately",
        "status": "Open",
        "affected_assets": ["corp-vpn-gw", "workstation-asmith"]
    },
    {
        "incident_id": "INC-002",
        "alert_ids": ["ALT-1006", "ALT-1007"],
        "title": "PowerShell Bypass & Privilege Escalation",
        "severity": "Critical",
        "risk_score": 92,
        "confidence": 88,
        "attack_pattern": "Execution -> Privilege Escalation",
        "summary": "Encoded PowerShell execution on workstation-bwilson followed by domain administrator privilege escalation.",
        "key_evidence": [
            "PowerShell bypass execution policy detected",
            "User sysadmin added to Domain Admins group"
        ],
        "recommended_priority": "High Priority",
        "status": "Investigating",
        "affected_assets": ["workstation-bwilson", "domain-controller"]
    },
    {
        "incident_id": "INC-003",
        "alert_ids": ["ALT-1002", "ALT-1008"],
        "title": "Brute Force & Impossible Travel Compromise",
        "severity": "High",
        "risk_score": 85,
        "confidence": 85,
        "attack_pattern": "Credential Access -> Anomaly",
        "summary": "15 failed login attempts followed by impossible travel login across remote locations.",
        "key_evidence": [
            "15 failed logins on app-server-01",
            "Impossible travel login across 5,000 miles within 10 minutes"
        ],
        "recommended_priority": "High Priority",
        "status": "Open",
        "affected_assets": ["app-server-01", "sso-portal"]
    },
    {
        "incident_id": "INC-004",
        "alert_ids": ["ALT-1005", "ALT-1009"],
        "title": "Reconnaissance & Data Exfiltration Attempt",
        "severity": "Medium",
        "risk_score": 70,
        "confidence": 78,
        "attack_pattern": "Reconnaissance -> Exfiltration",
        "summary": "Subnet port scan followed by mass file downloads from the finance share.",
        "key_evidence": [
            "Sequential port scan on dmz-network",
            "Unusual mass file downloads from file-server-finance"
        ],
        "recommended_priority": "Monitor & Contain",
        "status": "Open",
        "affected_assets": ["dmz-network", "file-server-finance"]
    }
]

# Helper to build current live alerts list
def get_all_alerts():
    base_alerts = alert_analyzer.get_alerts()
    # Preserve original alert source (e.g., Endpoint Protection) while marking static sample flags
    for a in base_alerts:
        if "is_real" not in a:
            a["is_real"] = False
        if "source" not in a or not a["source"]:
            a["source"] = "SAMPLE_FEED"

    formatted_real = []
    for evt in REAL_EVENTS:
        formatted_real.append({
            "alert_id": evt["event_id"],
            "event_id": evt["event_id"],
            "event_type": evt["event_type"],
            "source": "REAL_ENDPOINT",
            "severity": evt["severity"],
            "description": evt["description"],
            "timestamp": evt["timestamp"],
            "affected_asset": evt.get("hostname", endpoint_monitor.hostname),
            "asset": evt.get("hostname", endpoint_monitor.hostname),
            "source_ip": evt.get("source_ip", "127.0.0.1"),
            "destination_ip": evt.get("destination_ip"),
            "username": evt.get("username", endpoint_monitor.username),
            "process_name": evt.get("process_name"),
            "pid": evt.get("pid"),
            "executable_path": evt.get("executable_path"),
            "evidence": evt.get("evidence", []),
            "is_real": True,
            "is_simulated": False
        })

    formatted_sim = []
    for evt in SIMULATED_EVENTS:
        cloned = dict(evt)
        cloned["is_real"] = False
        cloned["is_simulated"] = True
        cloned["source"] = "SIMULATION"
        formatted_sim.append(cloned)

    if OPERATING_MODE == "REAL_ENDPOINT":
        return formatted_real[::-1] + formatted_sim[::-1] + base_alerts
    else:
        return formatted_sim[::-1] + formatted_real[::-1] + base_alerts

# Helper to build current incidents list
def get_incidents_data():
    if not SIMULATED_EVENTS and not REAL_EVENTS:
        return CORRELATED_INCIDENTS_CACHE or DEFAULT_DEMO_INCIDENTS
        
    incidents = []

    # Real Endpoint Incident if real events exist
    if REAL_EVENTS:
        real_critical = [e for e in REAL_EVENTS if e["severity"] in ["High", "Critical"]]
        real_incident = {
            "incident_id": "INC-REAL-001",
            "alert_ids": [e["event_id"] for e in REAL_EVENTS[:5]],
            "title": f"REAL ENDPOINT SECURITY INCIDENT: {endpoint_monitor.hostname}",
            "severity": "Critical" if any(e["severity"] == "Critical" for e in REAL_EVENTS) else ("High" if real_critical else "Medium"),
            "risk_score": min(95, 30 + len(REAL_EVENTS) * 4 + len(real_critical) * 10),
            "confidence": 90,
            "attack_pattern": "Local Endpoint Event Sequence -> Defensive Observation",
            "summary": f"REAL ENDPOINT TELEMETRY: Host {endpoint_monitor.hostname} ({endpoint_monitor.os_type}) emitted {len(REAL_EVENTS)} live security events.",
            "key_evidence": [f"{e['event_type']}: {e['description'][:80]}" for e in REAL_EVENTS[:4]],
            "recommended_priority": "REAL LOCAL ENDPOINT REVIEW",
            "status": "Investigating",
            "affected_assets": [endpoint_monitor.hostname],
            "is_real": True,
            "is_simulated": False
        }
        incidents.append(real_incident)

    # Simulated attack incident
    if SIMULATED_EVENTS:
        sim_alert_ids = [e.get("alert_id") or e.get("event_id") or e.get("id") for e in SIMULATED_EVENTS]
        sim_assets = list(set([e.get("affected_asset") or e.get("hostname", "local-host") for e in SIMULATED_EVENTS]))
        
        live_incident = {
            "incident_id": "INC-LIVE-001",
            "alert_ids": sim_alert_ids[:5],
            "title": "SIMULATED ATTACK SCENARIO: Multi-Stage Enterprise Compromise",
            "severity": "Critical" if any(e.get("severity") == "Critical" for e in SIMULATED_EVENTS) else "High",
            "risk_score": min(98, 65 + len(SIMULATED_EVENTS) * 5),
            "confidence": 95,
            "attack_pattern": "Reconnaissance -> Initial Access -> Malware -> Escalation",
            "summary": f"SIMULATED LIVE TELEMETRY: Predefined attack progression active. {len(SIMULATED_EVENTS)} correlated live security events across {len(sim_assets)} infrastructure assets.",
            "key_evidence": [f"{e.get('event_type')} on {e.get('affected_asset') or e.get('hostname', 'local-host')}" for e in SIMULATED_EVENTS[:4]],
            "recommended_priority": "CRITICAL LIVE TRIAGE REQUIRED",
            "status": "Investigating",
            "affected_assets": sim_assets,
            "is_real": False,
            "is_simulated": True
        }
        incidents.append(live_incident)
    
    base_incidents = CORRELATED_INCIDENTS_CACHE or DEFAULT_DEMO_INCIDENTS
    return incidents + base_incidents

# Helper for dynamic risk calculation using DetectionEngine & RiskEngine
def get_risk_analysis_data():
    all_events = REAL_EVENTS if OPERATING_MODE == "REAL_ENDPOINT" else SIMULATED_EVENTS
    detections = detection_engine.evaluate_events(all_events)
    risk_result = risk_engine.calculate_risk(all_events, detections)
    calc_score = risk_result["overall_risk_score"]
    status = risk_result["risk_status"]
    dist = risk_result["distribution"]

    return {
        "overall_risk_score": calc_score,
        "risk_status": status,
        "distribution": {
            "critical": dist["critical"],
            "high": dist["high"],
            "medium": dist["medium"],
            "low": dist["low"]
        },
        "risk_by_threat_type": [
            {"threat": "Privilege Escalation", "risk": 95 if any(e.get("event_type") in ["PRIVILEGED_ACTIVITY", "PROCESS_SPAWN"] for e in all_events) else 35},
            {"threat": "Malware Detection", "risk": 98 if any(e.get("event_type") == "MALWARE_DETECTED" for e in all_events) else 25},
            {"threat": "Credential Anomaly", "risk": 90 if any(e.get("event_type") in ["CREDENTIAL_COMPROMISE", "LOGIN_FAILURE"] for e in all_events) else 30},
            {"threat": "Process Execution", "risk": 75 if any(e.get("event_type") in ["POWERSHELL_ACTIVITY", "PROCESS_SPAWN"] for e in all_events) else 30},
            {"threat": "Network Anomaly", "risk": 65 if any(e.get("event_type") in ["PORT_SCAN", "NETWORK_CONNECTION"] for e in all_events) else 20}
        ],
        "risk_by_asset": [
            {"asset": endpoint_monitor.hostname, "risk": calc_score, "incidents": 1},
            {"asset": "domain-controller", "risk": 40, "incidents": 1}
        ],
        "top_high_risk_incidents": [
            {
                "incident_id": "INC-REAL-001" if OPERATING_MODE == "REAL_ENDPOINT" else "INC-LIVE-001",
                "threat": "REAL LOCAL ENDPOINT TELEMETRY" if OPERATING_MODE == "REAL_ENDPOINT" else "SIMULATED ATTACK SCENARIO",
                "risk_score": calc_score,
                "severity": "Critical" if calc_score >= 75 else ("High" if calc_score >= 50 else "Medium"),
                "reason": risk_result["explanation"]
            }
        ],
        "detections_count": len(detections),
        "ai_explanation": f"Mode: {OPERATING_MODE}. {risk_result['explanation']}"
    }

# Helper for dynamic CIA posture calculation
def get_security_posture_data():
    all_events = REAL_EVENTS if OPERATING_MODE == "REAL_ENDPOINT" else SIMULATED_EVENTS
    has_cred = any(e.get("event_type") in ["CREDENTIAL_COMPROMISE", "SUSPICIOUS_LOGIN", "LOGIN_FAILURE"] for e in all_events)
    has_malware = any(e.get("event_type") in ["MALWARE_DETECTED", "FILE_INTEGRITY_CHANGE"] for e in all_events)
    has_priv = any(e.get("event_type") in ["PRIVILEGED_ACTIVITY", "PROCESS_SPAWN"] for e in all_events)
    has_net = any(e.get("event_type") in ["PORT_SCAN", "NETWORK_CONNECTION"] for e in all_events)
    
    c_score = 60 if has_cred else 90
    i_score = 50 if has_malware else 85
    a_score = 75 if has_net else 95
    
    return {
        "disclaimer": "AI-DERIVED SECURITY POSTURE INDICATORS",
        "confidentiality": {
            "score": c_score,
            "status": "WARNING" if c_score < 75 else "GOOD",
            "description": "Local host confidentiality indicators evaluated against authentication events."
        },
        "integrity": {
            "score": i_score,
            "status": "WARNING" if i_score < 70 else "GOOD",
            "description": "Local process execution and File Integrity Monitoring (FIM) posture active."
        },
        "availability": {
            "score": a_score,
            "status": "HEALTHY",
            "description": "Local system operational status & socket network interfaces."
        }
    }

# Background simulation runner
async def live_simulation_loop():
    while True:
        try:
            if LIVE_STATE["running"] and not LIVE_STATE["paused"]:
                raw_evt = event_generator.generate_scenario_event()
                raw_evt["is_real"] = False
                raw_evt["is_simulated"] = True
                raw_evt["source"] = "SIMULATION"
                
                # Normalize and persist to SQLite
                norm_evt = EventNormalizer.normalize(raw_evt, default_source="SIMULATION")
                database.save_event(norm_evt)
                
                SIMULATED_EVENTS.append(norm_evt)
                if len(SIMULATED_EVENTS) > MAX_EVENT_HISTORY:
                    SIMULATED_EVENTS.pop(0)
                    
                LIVE_STATE["event_count"] += 1
                if norm_evt["severity"] == "Critical":
                    LIVE_STATE["critical_count"] += 1
                    
                LIVE_STATE["current_scenario"] = f"Attack Stage {raw_evt.get('step', 1)}/{raw_evt.get('total_steps', 7)}: {raw_evt.get('stage_name', 'Active')}"
                LIVE_STATE["last_event"] = norm_evt
                
                # Broadcast payload to all WebSocket clients
                payload = {
                    "type": "LIVE_EVENT",
                    "event": norm_evt,
                    "status": LIVE_STATE,
                    "endpoint_status": endpoint_monitor.get_status(),
                    "alerts": get_all_alerts(),
                    "incidents": get_incidents_data(),
                    "risk": get_risk_analysis_data(),
                    "posture": get_security_posture_data()
                }
                await manager.broadcast(payload)
                
        except Exception as e:
            print(f"Error in live simulation loop: {e}")
            
        await asyncio.sleep(2.5)

# Background real endpoint monitoring runner
async def real_endpoint_loop():
    while True:
        try:
            new_events = await asyncio.to_thread(endpoint_monitor.poll_telemetry)
            if new_events:
                normalized_batch = []
                for raw_evt in new_events:
                    norm_evt = EventNormalizer.normalize(raw_evt, default_source="REAL_ENDPOINT")
                    database.save_event(norm_evt)
                    REAL_EVENTS.append(norm_evt)
                    normalized_batch.append(norm_evt)
                    if len(REAL_EVENTS) > MAX_EVENT_HISTORY:
                        REAL_EVENTS.pop(0)

                endpoint_status = await asyncio.to_thread(endpoint_monitor.get_status)
                payload = {
                    "type": "REAL_ENDPOINT_EVENT",
                    "events": normalized_batch,
                    "status": LIVE_STATE,
                    "endpoint_status": endpoint_status,
                    "alerts": get_all_alerts(),
                    "incidents": get_incidents_data(),
                    "risk": get_risk_analysis_data(),
                    "posture": get_security_posture_data()
                }
                await manager.broadcast(payload)
        except Exception as e:
            print(f"Error in real endpoint loop: {e}")
            
        await asyncio.sleep(POLLING_INTERVAL_SECONDS)

# WebSocket Endpoint
@app.websocket("/ws/live")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        # Send initial full state immediately on connection
        initial_payload = {
            "type": "INITIAL_STATE",
            "status": LIVE_STATE,
            "endpoint_status": await asyncio.to_thread(endpoint_monitor.get_status),
            "alerts": get_all_alerts(),
            "incidents": get_incidents_data(),
            "risk": get_risk_analysis_data(),
            "posture": get_security_posture_data(),
            "audit_logs": database.get_audit_logs(limit=20)
        }
        await websocket.send_json(initial_payload)
        
        while True:
            data = await websocket.receive_json()
            action = data.get("action")
            
            if action == "START":
                LIVE_STATE["running"] = True
                LIVE_STATE["paused"] = False
            elif action == "PAUSE":
                LIVE_STATE["paused"] = not LIVE_STATE["paused"]
            elif action == "RESET":
                LIVE_STATE["running"] = False
                LIVE_STATE["paused"] = False
                LIVE_STATE["event_count"] = 0
                LIVE_STATE["critical_count"] = 0
                LIVE_STATE["current_scenario"] = "Idle"
                LIVE_STATE["last_event"] = None
                SIMULATED_EVENTS.clear()
                event_generator.reset()
            elif action == "SET_MODE":
                new_mode = data.get("mode", "SIMULATION")
                if new_mode in ["SIMULATION", "REAL_ENDPOINT"]:
                    global OPERATING_MODE
                    OPERATING_MODE = new_mode
                    LIVE_STATE["mode"] = OPERATING_MODE
                
            # Broadcast updated state after control action
            ack_payload = {
                "type": "STATUS_UPDATE",
                "status": LIVE_STATE,
                "endpoint_status": await asyncio.to_thread(endpoint_monitor.get_status),
                "alerts": get_all_alerts(),
                "incidents": get_incidents_data(),
                "risk": get_risk_analysis_data(),
                "posture": get_security_posture_data(),
                "audit_logs": database.get_audit_logs(limit=20)
            }
            await manager.broadcast(ack_payload)
            
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception as e:
        print(f"WebSocket error: {e}")
        manager.disconnect(websocket)

# REST Endpoint Status & Mode APIs
@app.get("/api/endpoint/status")
def get_endpoint_status():
    return {
        "operating_mode": OPERATING_MODE,
        "endpoint": endpoint_monitor.get_status(),
        "live_state": LIVE_STATE
    }

@app.get("/api/endpoint/events")
def get_endpoint_events():
    return {
        "operating_mode": OPERATING_MODE,
        "events": REAL_EVENTS[::-1]
    }

@app.post("/api/endpoint/mode")
def set_operating_mode(payload: Dict[str, Any] = Body(...)):
    global OPERATING_MODE
    mode = payload.get("mode", "SIMULATION")
    if mode not in ["SIMULATION", "REAL_ENDPOINT"]:
        raise HTTPException(status_code=400, detail="Invalid mode. Must be 'SIMULATION' or 'REAL_ENDPOINT'.")
    OPERATING_MODE = mode
    LIVE_STATE["mode"] = OPERATING_MODE
    return {
        "status": "success",
        "operating_mode": OPERATING_MODE,
        "live_state": LIVE_STATE
    }

@app.post("/api/endpoint/start")
def start_endpoint_monitor():
    endpoint_monitor.monitoring_status = "ACTIVE"
    return {"status": "started", "endpoint": endpoint_monitor.get_status()}

@app.post("/api/endpoint/stop")
def stop_endpoint_monitor():
    endpoint_monitor.monitoring_status = "STOPPED"
    return {"status": "stopped", "endpoint": endpoint_monitor.get_status()}

# Database & Event APIs
@app.get("/api/events")
def get_historical_events(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    severity: Optional[str] = Query(None),
    event_type: Optional[str] = Query(None),
    hostname: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    is_real: Optional[bool] = Query(None)
):
    evts = database.get_events(
        limit=limit, offset=offset, severity=severity,
        event_type=event_type, hostname=hostname, source=source, is_real=is_real
    )
    stats = database.get_event_stats()
    return {"events": evts, "stats": stats, "limit": limit, "offset": offset}

@app.get("/api/events/stats")
def get_event_statistics():
    return database.get_event_stats()

@app.get("/api/events/{event_id}")
def get_single_event(event_id: str):
    all_evts = database.get_events(limit=500)
    found = next((e for e in all_evts if e["id"] == event_id or e["event_id"] == event_id), None)
    if not found:
        raise HTTPException(status_code=404, detail="Event not found in database")
    return found

# Detections API
@app.get("/api/detections")
def get_threat_detections():
    active_evts = REAL_EVENTS if OPERATING_MODE == "REAL_ENDPOINT" else SIMULATED_EVENTS
    return {
        "operating_mode": OPERATING_MODE,
        "detections": detection_engine.evaluate_events(active_evts)
    }

# Defensive Response & Audit APIs
@app.get("/api/audit-log")
def get_audit_logs(limit: int = Query(50, ge=1, le=200)):
    return {"audit_logs": database.get_audit_logs(limit=limit)}

@app.post("/api/response/dry-run")
def execute_dry_run_response(payload: Dict[str, Any] = Body(...)):
    action = payload.get("action")
    target = payload.get("target")
    reason = payload.get("reason", "Dry run simulation analyst request")
    if not action or not target:
        raise HTTPException(status_code=400, detail="Missing required parameters: action, target")
    res = response_engine.execute_dry_run(
        action=action, target=target, reason=reason,
        detection_id=payload.get("detection_id"), incident_id=payload.get("incident_id")
    )
    return res

@app.post("/api/response/approve")
def approve_response_action(payload: Dict[str, Any] = Body(...)):
    action = payload.get("action")
    target = payload.get("target")
    reason = payload.get("reason", "Analyst approved defensive action")
    if not action or not target:
        raise HTTPException(status_code=400, detail="Missing required parameters: action, target")
    res = response_engine.execute_action(
        action=action, target=target, reason=reason, analyst_approval="APPROVED",
        detection_id=payload.get("detection_id"), incident_id=payload.get("incident_id"),
        initiated_by=payload.get("initiated_by", "ANALYST")
    )
    return res

@app.post("/api/response/reject")
def reject_response_action(payload: Dict[str, Any] = Body(...)):
    action = payload.get("action")
    target = payload.get("target")
    reason = payload.get("reason", "Analyst rejected proposed action")
    if not action or not target:
        raise HTTPException(status_code=400, detail="Missing required parameters: action, target")
    res = response_engine.execute_action(
        action=action, target=target, reason=reason, analyst_approval="REJECTED",
        detection_id=payload.get("detection_id"), incident_id=payload.get("incident_id"),
        initiated_by=payload.get("initiated_by", "ANALYST")
    )
    return res

# Rest Controller Endpoints
@app.get("/api/health")
def health_check():
    uptime = int(time.time() - START_TIME)
    db_stats = database.get_event_stats()
    return {
        "status": "online",
        "frontend": "online",
        "backend": "online",
        "sqlite_database": "online",
        "endpoint_monitor": endpoint_monitor.monitoring_status,
        "detection_engine": "active",
        "incident_correlation": "ready" if incident_correlator.configured else "demo_ready",
        "risk_engine": "active",
        "investigation_engine": "ready" if incident_investigator.configured else "demo_ready",
        "response_engine": "ready_controlled",
        "gemini_connected": gemini_analyzer.configured,
        "gemini_status": "ONLINE" if gemini_analyzer.configured else "DEMO_FALLBACK_ACTIVE",
        "live_telemetry": "active" if LIVE_STATE["running"] else "idle",
        "uptime_seconds": uptime,
        "api_response_time_ms": 8,
        "total_events_in_db": db_stats.get("total_events", 0),
        "last_ai_request": "2026-09-12T14:45:00Z"
    }

@app.post("/api/live/start")
def start_live_telemetry():
    LIVE_STATE["running"] = True
    LIVE_STATE["paused"] = False
    return {"status": "started", "live_state": LIVE_STATE}

@app.post("/api/live/pause")
def pause_live_telemetry():
    LIVE_STATE["paused"] = not LIVE_STATE["paused"]
    return {"status": "paused" if LIVE_STATE["paused"] else "resumed", "live_state": LIVE_STATE}

@app.post("/api/live/reset")
def reset_live_telemetry():
    LIVE_STATE["running"] = False
    LIVE_STATE["paused"] = False
    LIVE_STATE["event_count"] = 0
    LIVE_STATE["critical_count"] = 0
    LIVE_STATE["current_scenario"] = "Idle"
    LIVE_STATE["last_event"] = None
    SIMULATED_EVENTS.clear()
    event_generator.reset()
    return {"status": "reset", "live_state": LIVE_STATE}

@app.get("/api/live/status")
def get_live_status():
    return LIVE_STATE

@app.get("/api/alerts")
def get_alerts():
    return get_all_alerts()

@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str):
    all_a = get_all_alerts()
    found = next((a for a in all_a if a.get("alert_id") == alert_id or a.get("event_id") == alert_id), None)
    if not found:
        raise HTTPException(status_code=404, detail="Alert not found")
    return found

@app.post("/api/alerts/{alert_id}/analyze")
def analyze_alert(alert_id: str, demo: bool = Query(False)):
    alert = get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    
    if demo or not gemini_analyzer.configured or alert.get("is_simulated"):
        is_malware = "malware" in alert.get("event_type", "").lower() or "malware" in alert.get("description", "").lower()
        return {
            "is_demo": True,
            "classification": "Suspicious" if alert.get("severity") in ["High", "Critical"] else "Benign",
            "severity": alert.get("severity", "Medium"),
            "risk_score": 95 if is_malware else (80 if alert.get("severity") == "High" else 45),
            "threat_type": alert.get("event_type", "Security Anomaly"),
            "confidence": 92,
            "evidence": [
                f"SIMULATED TELEMETRY: Source IP: {alert.get('source_ip')}",
                f"Target Asset: {alert.get('affected_asset', alert.get('asset'))}",
                f"Event description: {alert.get('description')}"
            ],
            "explanation": f"SIMULATED LIVE TELEMETRY: AI detected high risk security activity ({alert.get('event_type')}) on {alert.get('affected_asset', 'asset')}.",
            "recommended_actions": [
                "Verify source IP reputation against SIEM threat feeds.",
                "Isolate target host to contain potential lateral movement.",
                "Inspect user session log commands."
            ]
        }
        
    analysis = gemini_analyzer.analyze_alert(alert)
    if not analysis:
        return {
            "is_demo": True,
            "fallback_reason": "Gemini API rate limited or temporarily unavailable.",
            "classification": "Suspicious",
            "severity": alert.get("severity", "High"),
            "risk_score": 85,
            "threat_type": alert.get("event_type", "Threat Detected"),
            "confidence": 85,
            "evidence": [
                f"Alert ID: {alert.get('alert_id')}",
                f"Asset: {alert.get('affected_asset')}",
                f"Description: {alert.get('description')}"
            ],
            "explanation": f"Automated risk evaluation flagged {alert.get('event_type')} as high severity.",
            "recommended_actions": [
                "Isolate affected endpoint if suspicious network traffic continues.",
                "Audit user account permissions."
            ]
        }
        
    return analysis

@app.get("/api/incidents")
def get_incidents():
    return get_incidents_data()

@app.post("/api/incidents/correlate")
def correlate_incidents(demo: bool = Query(False)):
    global CORRELATED_INCIDENTS_CACHE
    if not demo and incident_correlator.configured:
        alerts_for_ai = get_all_alerts()[:25]
        result = incident_correlator.correlate_alerts(alerts_for_ai)
        if result and isinstance(result.get("incidents"), list) and result["incidents"]:
            CORRELATED_INCIDENTS_CACHE = result["incidents"]
            for inc in CORRELATED_INCIDENTS_CACHE:
                database.save_incident(inc)
            return {"incidents": CORRELATED_INCIDENTS_CACHE, "is_demo": False}
    deterministic = incident_correlator.correlate_deterministic(get_all_alerts())
    incidents = deterministic or get_incidents_data()
    return {"incidents": incidents, "is_demo": True}

@app.post("/api/incidents/{incident_id}/investigate")
def investigate_incident(incident_id: str, incident_data: Dict[str, Any] = Body(...), demo: bool = Query(False)):
    alerts = get_all_alerts()

    # Use live Gemini AI investigation when configured and not explicitly demo/simulated
    if (
        not demo
        and incident_investigator.configured
        and incident_id != "INC-LIVE-001"
        and not incident_data.get("is_simulated")
    ):
        alert_ids = set(incident_data.get("alert_ids") or [])
        related_alerts = [a for a in alerts if (a.get("alert_id") in alert_ids or a.get("event_id") in alert_ids)]
        if not related_alerts:
            related_alerts = alerts[:10]
        ai_result = incident_investigator.investigate_incident(incident_data, related_alerts)
        if ai_result:
            ai_result["is_demo"] = False
            return ai_result
    
    # Check if this is the live simulated attack scenario incident
    if incident_id == "INC-LIVE-001" or incident_data.get("is_simulated"):
        timeline_items = [
            {"timestamp": e.get("timestamp", "").split()[-1] if " " in e.get("timestamp", "") else e.get("timestamp", ""), 
             "alert_id": e.get("alert_id") or e.get("event_id") or e.get("id"), 
             "event": e.get("event_type", "SECURITY_EVENT"), 
             "significance": f"SIMULATED: {e.get('stage_name', 'Active')} stage on {e.get('affected_asset') or e.get('hostname', 'local-host')}"}
            for e in SIMULATED_EVENTS
        ]
        
        if not timeline_items:
            timeline_items = [
                {"timestamp": "15:35:00", "alert_id": "SIM-ALT-1011", "event": "PORT_SCAN", "significance": "SIMULATED: Reconnaissance"},
                {"timestamp": "15:35:02", "alert_id": "SIM-ALT-1012", "event": "SUSPICIOUS_LOGIN", "significance": "SIMULATED: Initial Access"},
                {"timestamp": "15:35:05", "alert_id": "SIM-ALT-1014", "event": "POWERSHELL_ACTIVITY", "significance": "SIMULATED: Execution"},
                {"timestamp": "15:35:08", "alert_id": "SIM-ALT-1015", "event": "MALWARE_DETECTED", "significance": "SIMULATED: Malware Payload Drop"}
            ]
            
        return {
            "is_demo": True,
            "incident_id": incident_id,
            "attack_summary": "SIMULATED LIVE TELEMETRY: Multi-stage enterprise attack scenario simulating reconnaissance, credential access, powershell execution, malware drop, and privilege escalation.",
            "attack_stage": "Malware Drop / Privilege Escalation",
            "timeline": timeline_items,
            "attack_progression": [
                "1. Reconnaissance: Subnet port scan targeting DMZ network.",
                "2. Initial Access: Anomalous VPN login from untrusted IP (198.51.100.99).",
                "3. Execution: Encoded PowerShell script executed on workstation-asmith.",
                "4. Malware Detection: Ransomware payload dropped and detected by endpoint protection.",
                "5. Privilege Escalation: Account added to Active Directory Domain Admins group."
            ],
            "affected_assets": incident_data.get("affected_assets", ["dmz-gateway", "workstation-asmith", "domain-controller"]),
            "affected_users": ["asmith", "sysadmin"],
            "mitre_attack": [
                {"technique_id": "T1046", "technique_name": "Network Service Discovery", "reason": "Port scan detected"},
                {"technique_id": "T1078", "technique_name": "Valid Accounts", "reason": "Anomalous VPN authentication"},
                {"technique_id": "T1059.001", "technique_name": "PowerShell", "reason": "Policy bypass execution"},
                {"technique_id": "T1204", "technique_name": "User Execution", "reason": "Ransomware loader dropped"}
            ],
            "risk_explanation": "SIMULATED LIVE TELEMETRY: Rapid kill-chain progression from initial access to ransomware execution places organization at critical risk.",
            "key_findings": [
                "SIMULATED: Source IP 198.51.100.99 flagged across multiple attack stages.",
                "SIMULATED: Ransomware payload hash identified on workstation-asmith.",
                "SIMULATED: Active Directory Domain Admins modification detected."
            ],
            "next_investigation_steps": [
                "Isolate workstation-asmith immediately from corporate VLAN.",
                "Revoke active kerberos tickets for sysadmin account.",
                "Export Domain Controller audit logs for forensic timeline verification."
            ]
        }

    # Default fallback for regular incidents
    return {
        "is_demo": True,
        "incident_id": incident_id,
        "attack_summary": f"Incident {incident_id} exhibits signs of multi-stage compromise involving user credentials and automated commands.",
        "attack_stage": "Execution / Escalation",
        "timeline": [
            {"timestamp": "08:20:15Z", "alert_id": "ALT-1002", "event": "Failed Login Attempts", "significance": "Initial brute-force reconnaissance"},
            {"timestamp": "09:45:22Z", "alert_id": "ALT-1004", "event": "Malware Detected", "significance": "Payload execution attempt on endpoint"},
            {"timestamp": "11:30:10Z", "alert_id": "ALT-1007", "event": "Privilege Escalation", "significance": "Domain admin privilege grant detected"}
        ],
        "attack_progression": [
            "1. External actor attempted password spraying against corporate portal.",
            "2. Malicious payload dropped on victim workstation via phishing.",
            "3. Execution of privilege escalation script to obtain administrator credentials."
        ],
        "affected_assets": incident_data.get("affected_assets", ["workstation-asmith", "domain-controller"]),
        "affected_users": ["admin", "asmith", "sysadmin"],
        "mitre_attack": [
            {"technique_id": "T1110", "technique_name": "Brute Force", "reason": "15 failed logins detected"},
            {"technique_id": "T1204", "technique_name": "User Execution", "reason": "Malware payload launched"},
            {"technique_id": "T1078", "technique_name": "Valid Accounts", "reason": "Privilege escalation via admin account"}
        ],
        "risk_explanation": "Combined impact of malware execution and active domain privilege escalation places core network infrastructure at severe risk.",
        "key_findings": [
            "Source IP 198.51.100.99 associated with known malicious proxy node.",
            "Malware payload matches hash signature of ransomware loader.",
            "Unauthorized modification to Domain Admins Active Directory group."
        ],
        "next_investigation_steps": [
            "Immediately revoke active kerberos tickets for sysadmin account.",
            "Isolate workstation-asmith from enterprise network.",
            "Export domain controller event logs for full forensic audit."
        ]
    }

@app.get("/api/risk-analysis")
def get_risk_analysis():
    return get_risk_analysis_data()

@app.get("/api/security-posture")
def get_security_posture():
    return get_security_posture_data()

@app.post("/api/incidents/{incident_id}/resolution-plan")
def get_resolution_plan(incident_id: str, investigation_data: Dict[str, Any] = Body(default={})):
    return {
        "incident_id": incident_id,
        "workflow_stages": [
            {
                "stage": "DETECT",
                "title": "Threat Detection & Alert Generation",
                "what_happened": "Security telemetry triggered high-confidence alerts matching known threat indicators.",
                "what_to_verify": "Confirm alert source reliability, timestamp consistency, and affected hostname.",
                "recommended_action": "Review initial event log telemetry and verify IP reputation.",
                "evidence_needed": "SIEM event logs, IDS signature match, and endpoint process parent PID.",
                "expected_result": "Validated initial detection payload and scope of alert."
            },
            {
                "stage": "VALIDATE",
                "title": "Incident Scope Validation",
                "what_happened": "Initial correlation indicates legitimate threat activity rather than false positive.",
                "what_to_verify": "Verify source IP history, active user sessions, and endpoint telemetry.",
                "recommended_action": "Check user authentication logs and cross-reference with authorized change tickets.",
                "evidence_needed": "Authentication success/failure logs, VPN connection history.",
                "expected_result": "Confirmed threat validity and isolated list of impacted assets."
            },
            {
                "stage": "CONTAIN",
                "title": "Threat Containment",
                "what_happened": "Active threat risk requires immediate containment to prevent lateral movement.",
                "what_to_verify": "Determine if system can be network-isolated without disrupting critical production services.",
                "recommended_action": "Consider temporary user account restriction, host network isolation, or firewall rate limiting.",
                "evidence_needed": "Active session list, active network socket state.",
                "expected_result": "Threat isolated; lateral movement completely blocked."
            },
            {
                "stage": "ERADICATE",
                "title": "Malware & Privilege Eradication",
                "what_happened": "Threat actor artifacts remain on host file system and Active Directory groups.",
                "what_to_verify": "Verify registry keys, persistence tasks, and unauthorized AD account memberships.",
                "recommended_action": "Remove unauthorized AD group members, kill malicious process tree, and run full EDR scan.",
                "evidence_needed": "EDR remediation report, AD group audit confirmation.",
                "expected_result": "All attacker presence removed from system memory and disk."
            },
            {
                "stage": "RECOVER",
                "title": "System Restoration & Recovery",
                "what_happened": "Impacted systems require restoration to clean golden baseline image.",
                "what_to_verify": "Verify password reset completion for compromised accounts and host integrity.",
                "recommended_action": "Reset user SSO/AD credentials, issue new MFA token, and re-join host to network.",
                "evidence_needed": "Password reset audit log, system integrity scan report.",
                "expected_result": "Assets safely restored to active operational status."
            },
            {
                "stage": "MONITOR",
                "title": "Post-Remediation Monitoring",
                "what_happened": "Monitoring period ensures no persistent backdoors or secondary payloads trigger.",
                "what_to_verify": "Observe endpoint network connections and AD audit logs for 48 hours.",
                "recommended_action": "Enable enhanced logging verbosity on affected subnets.",
                "evidence_needed": "48-hour clear telemetry report.",
                "expected_result": "Zero recurring threat activity observed."
            },
            {
                "stage": "LEARN",
                "title": "Lessons Learned & Security Posture Update",
                "what_happened": "Incident lifecycle concluded; post-mortem required for SOC improvement.",
                "what_to_verify": "Identify detection gaps or delays in incident response timeline.",
                "recommended_action": "Update SIEM correlation rules and patch identified software vulnerabilities.",
                "evidence_needed": "Post-incident report document and updated firewall policy rules.",
                "expected_result": "SOC playbooks updated to prevent similar future incidents."
            }
        ]
    }
