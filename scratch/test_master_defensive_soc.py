"""
Master End-to-End Test Suite for AI SOC Analyst Real-World Defensive SOC Platform.
Tests Event Normalizer, SQLite Database, Detection Engine, Risk Engine, Response Engine, REST APIs, and WebSocket streaming.
"""

import sys
import os
sys.path.insert(0, os.getcwd())
import time
import json
import asyncio
import requests
import websockets

BASE_URL = "http://127.0.0.1:8000"
WS_URL = "ws://127.0.0.1:8000/ws/live"

def test_unit_components():
    print("\n--- 1. Testing Core Backend Subsystems ---")
    
    # 1. Endpoint Monitor
    from backend.core.endpoint_monitor import EndpointMonitor
    em = EndpointMonitor()
    status = em.get_status()
    assert "hostname" in status, "Missing hostname in status"
    assert "os_type" in status, "Missing os_type in status"
    print(f"[OK] EndpointMonitor: Host={status['hostname']}, OS={status['os_type']} {status['os_release']}, Admin={status['is_admin']}")

    # 2. Event Normalizer
    from backend.core.event_normalizer import EventNormalizer
    raw_sample = {
        "event_type": "POWERSHELL_ACTIVITY",
        "severity": "High",
        "description": "Encoded powershell command",
        "affected_asset": "workstation-01",
        "username": "asmith"
    }
    norm = EventNormalizer.normalize(raw_sample, default_source="REAL_ENDPOINT")
    assert norm["is_real"] is True, "Normalized is_real should be True for REAL_ENDPOINT"
    assert norm["source"] == "REAL_ENDPOINT", "Normalized source mismatch"
    assert "id" in norm and "ingestion_time" in norm, "Normalized missing required schema fields"
    print(f"[OK] EventNormalizer: Normalized ID={norm['id']}, Source={norm['source']}, IsReal={norm['is_real']}")

    # 3. Security Database (SQLite)
    from backend.core.database import SecurityDatabase
    db = SecurityDatabase("backend/data/test_suite_soc.db")
    saved = db.save_event(norm)
    assert saved is True, "Database save_event failed"
    evts = db.get_events(limit=10)
    assert len(evts) > 0, "Database get_events failed"
    stats = db.get_event_stats()
    assert stats["total_events"] >= 1, "Database event_stats count failed"
    print(f"[OK] SecurityDatabase (SQLite): Total events stored={stats['total_events']}, Real={stats['real_events']}")

    # 4. Detection Engine (12 Rules)
    from backend.core.detection_engine import DetectionEngine
    de = DetectionEngine()
    test_event_batch = [
        {"id": "EVT-1", "event_type": "LOGIN_FAILURE", "severity": "High", "description": "Failed logon 1"},
        {"id": "EVT-2", "event_type": "LOGIN_FAILURE", "severity": "High", "description": "Failed logon 2"},
        {"id": "EVT-3", "event_type": "LOGIN_FAILURE", "severity": "High", "description": "Failed logon 3"},
        {"id": "EVT-4", "event_type": "LOGIN_FAILURE", "severity": "High", "description": "Failed logon 4"},
        {"id": "EVT-5", "event_type": "LOGIN_FAILURE", "severity": "High", "description": "Failed logon 5"},
        {"id": "EVT-6", "event_type": "MALWARE_DETECTED", "severity": "Critical", "description": "Ransomware loader detected"},
        {"id": "EVT-7", "event_type": "POWERSHELL_ACTIVITY", "severity": "High", "description": "PowerShell -ExecutionPolicy Bypass"},
        {"id": "EVT-8", "event_type": "PRIVILEGED_ACTIVITY", "severity": "Critical", "description": "Added to Domain Admins"}
    ]
    detections = de.evaluate_events(test_event_batch)
    assert len(detections) >= 5, f"DetectionEngine rule evaluation returned only {len(detections)} rules"
    det_ids = [d["detection_id"] for d in detections]
    assert "DET-001" in det_ids, "DET-001 Repeated Failed Auth missing"
    assert "DET-002" in det_ids, "DET-002 Brute-force missing"
    assert "DET-005" in det_ids, "DET-005 Defender Malware missing"
    assert "DET-012" in det_ids, "DET-012 Multi-Stage Attack Pattern missing"
    print(f"[OK] DetectionEngine: Evaluated {len(detections)} high-confidence threat rules across test payload.")

    # 5. Risk Engine
    from backend.core.risk_engine import RiskEngine
    risk = RiskEngine.calculate_risk(test_event_batch, detections)
    assert risk["overall_risk_score"] >= 85, "Risk score should be >= 85 for critical threat batch"
    assert risk["risk_status"] == "CRITICAL", "Risk status should be CRITICAL"
    print(f"[OK] RiskEngine: Score={risk['overall_risk_score']}/100 [{risk['risk_status']}]. {risk['explanation']}")

    # 6. Response Engine (DRY RUN, Allowlist & Audit Logging)
    from backend.core.response_engine import ResponseEngine
    re = ResponseEngine(db=db)
    # Dry run
    dry_res = re.execute_dry_run("QUARANTINE_FILE", "C:/Projects/AI-SOC-Analyst/FIM_WATCH/test_loader.exe", "Test dry run")
    assert dry_res["status"] == "DRY_RUN_SUCCESS", "Dry run failed"
    
    # Process Allowlist Rejection
    blocked_proc = re.execute_action("TERMINATE_PROCESS", "svchost.exe", "Attempt stop svchost", "APPROVED")
    assert blocked_proc["status"] == "BLOCKED", "Allowlist should block system process termination"
    
    # Rejected action
    rejected = re.execute_action("QUARANTINE_FILE", "C:/test.exe", "Test reject", "REJECTED")
    assert rejected["status"] == "REJECTED", "Rejection handler failed"

    audit_logs = db.get_audit_logs(limit=10)
    assert len(audit_logs) >= 3, "Audit logging failed"
    print(f"[OK] ResponseEngine: Dry-Run, Rejection, and System Allowlist protection verified. Audit log records={len(audit_logs)}")

def test_rest_api():
    print("\n--- 2. Testing REST Endpoints ---")
    # Health API
    res = requests.get(f"{BASE_URL}/api/health")
    assert res.status_code == 200, f"Health check failed: {res.status_code}"
    print(f"[OK] GET /api/health: {res.json().get('status')} (DB: {res.json().get('sqlite_database')})")

    # Endpoint status
    res = requests.get(f"{BASE_URL}/api/endpoint/status")
    assert res.status_code == 200, f"Endpoint status failed: {res.status_code}"
    print(f"[OK] GET /api/endpoint/status: Mode={res.json().get('operating_mode')}")

    # Historical Events API with pagination
    res = requests.get(f"{BASE_URL}/api/events?limit=10&offset=0")
    assert res.status_code == 200, f"GET /api/events failed: {res.status_code}"
    ev_data = res.json()
    print(f"[OK] GET /api/events: Fetched {len(ev_data.get('events', []))} events. Total in DB={ev_data.get('stats', {}).get('total_events')}")

    # Detections API
    res = requests.get(f"{BASE_URL}/api/detections")
    assert res.status_code == 200, f"GET /api/detections failed: {res.status_code}"
    print(f"[OK] GET /api/detections: {len(res.json().get('detections', []))} active detections")

    # Audit Log API
    res = requests.get(f"{BASE_URL}/api/audit-log")
    assert res.status_code == 200, f"GET /api/audit-log failed: {res.status_code}"
    print(f"[OK] GET /api/audit-log: {len(res.json().get('audit_logs', []))} audit records")

    # Response Dry Run API
    res = requests.post(f"{BASE_URL}/api/response/dry-run", json={
        "action": "QUARANTINE_FILE",
        "target": "C:/Projects/AI-SOC-Analyst/FIM_WATCH/suspicious_payload.exe",
        "reason": "REST E2E test dry run"
    })
    assert res.status_code == 200, f"POST /api/response/dry-run failed: {res.status_code}"
    print(f"[OK] POST /api/response/dry-run: {res.json().get('status')}")

    # Response Approve API
    res = requests.post(f"{BASE_URL}/api/response/approve", json={
        "action": "PROPOSE_NETWORK_BLOCK",
        "target": "198.51.100.99",
        "reason": "REST E2E analyst approved network block proposal"
    })
    assert res.status_code == 200, f"POST /api/response/approve failed: {res.status_code}"
    print(f"[OK] POST /api/response/approve: {res.json().get('status')}")

async def test_websocket():
    print("\n--- 3. Testing Real-Time WebSocket Stream ---")
    async with websockets.connect(WS_URL) as ws:
        init_raw = await ws.recv()
        init_msg = json.loads(init_raw)
        assert init_msg.get("type") == "INITIAL_STATE", "WS missing INITIAL_STATE"
        assert "audit_logs" in init_msg, "WS initial payload missing audit_logs"
        print(f"[OK] WebSocket /ws/live connected. Initial payload includes status, risk, posture & audit logs.")

def main():
    print("==================================================")
    print("MASTER DEFENSIVE SOC END-TO-END TEST SUITE")
    print("==================================================")
    test_unit_components()
    test_rest_api()
    asyncio.run(test_websocket())
    print("\n==================================================")
    print("[SUCCESS] ALL DEFENSIVE SOC PLATFORM TESTS PASSED!")
    print("==================================================")

if __name__ == "__main__":
    main()
