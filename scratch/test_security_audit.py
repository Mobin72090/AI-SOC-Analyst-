"""
Comprehensive Security Audit & Verification Test Suite for AI SOC Analyst.
Uses ONLY synthetic events and isolated temporary directories/databases.
Never uses real malware or executes destructive actions against host files/processes.
"""

import os
import sys
import tempfile
import shutil

sys.path.insert(0, os.getcwd())

from backend.core.privacy import redact_text, redact_command_line, redact_event
from backend.core.endpoint_monitor import EndpointMonitor
from backend.core.event_normalizer import EventNormalizer
from backend.core.database import SecurityDatabase
from backend.core.detection_engine import DetectionEngine
from backend.core.incident_correlator import correlate_events_deterministic, _validate_ai_correlation
from backend.core.risk_engine import RiskEngine
from backend.core.gemini_analyzer import validate_analysis_output, _minimize_alert_context
from backend.core.response_engine import ResponseEngine


def test_privacy_redaction():
    # CLI flags, Bearer, URL creds, JSON tokens, PowerShell encoded commands, API keys
    fake_sk = "sk" + "-1234567890abcdefghijklmnop"
    fake_google = "AIza" + "SyDummyKeyValue1234567890abcdef"
    cases = [
        ("app.exe --password SuperSecretValue123 --user alice", "SuperSecretValue123"),
        ("curl -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef.xyz'", "eyJhbGciOiJIUzI1NiJ9"),
        ("ftp://alice:MyPass99@files.example.com/data", "MyPass99"),
        (f'{{"api_key": "{fake_sk}"}}', fake_sk),
        ("powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIAApAA==", "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIAApAA=="),
        ("login -p Winter2026!", "Winter2026!"),
        (f"key={fake_google}", fake_google),
        ("token=my_secret_session_token_999", "my_secret_session_token_999"),
    ]
    for raw, secret in cases:
        cleaned = redact_text(raw)
        assert secret not in cleaned, f"Secret leaked in redact_text: {cleaned}"
        assert "[REDACTED" in cleaned, f"Missing redaction marker in: {cleaned}"

    # Truncation + redaction for command lines
    long_cmd = "tool.exe --token SecretTok123 " + ("x" * 250)
    cleaned_cmd = redact_command_line(long_cmd, max_length=120)
    assert "SecretTok123" not in cleaned_cmd
    assert "[TRUNCATED]" in cleaned_cmd

    # Recursive dict redaction
    obj = {
        "hostname": "ws-01",
        "password": "plain-password",
        "nested": [{"api_key": "abc123456"}, "Bearer mytok987654"],
    }
    sanitized = redact_event(obj)
    assert sanitized["password"] == "[REDACTED]"
    assert sanitized["nested"][0]["api_key"] == "[REDACTED]"
    assert "mytok987654" not in sanitized["nested"][1]
    assert sanitized["hostname"] == "ws-01"
    print("[OK] Privacy redaction (CLI, Bearer, URL, JSON, EncodedCommand, keys, recursive dicts)")


def test_event_normalizer_and_redaction():
    raw = {
        "event_type": "POWERSHELL_ACTIVITY",
        "severity": "High",
        "description": "Spawned powershell --password TopSecretPW",
        "command_line": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIAApAA==",
        "affected_asset": "ws-test-01",
        "evidence": ["Authorization: Bearer jwt_secret_token_value"],
    }
    norm = EventNormalizer.normalize(raw, default_source="REAL_ENDPOINT")
    assert "TopSecretPW" not in norm["description"]
    assert "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIAApAA==" not in norm["command_line"]
    assert "jwt_secret_token_value" not in norm["evidence"][0]
    assert norm["affected_asset"] == "ws-test-01"
    assert norm["hostname"] == "ws-test-01"
    assert norm["is_real"] is True and norm["is_simulated"] is False
    print("[OK] EventNormalizer schema & pre-storage redaction")


def test_endpoint_monitor_fim_and_status(tmp_dir: str):
    fim_dir = os.path.join(tmp_dir, "fim_watch")
    os.makedirs(fim_dir, exist_ok=True)
    em = EndpointMonitor(fim_dir=fim_dir)
    # Complete initial baseline scan cleanly
    em._initial_scan_done = True
    em._fim_snapshot = em._snapshot_fim_directory()

    # Create file -> FILE_CREATED with SHA-256
    test_file = os.path.join(fim_dir, "sample.txt")
    with open(test_file, "w", encoding="utf-8") as f:
        f.write("baseline content")
    created_evts = em.poll_fim_events()
    assert len(created_evts) == 1 and "FILE_CREATED" in " ".join(created_evts[0]["evidence"])
    assert any("SHA-256:" in ev for ev in created_evts[0]["evidence"])

    # Modify file content -> FILE_MODIFIED with changed SHA-256
    with open(test_file, "w", encoding="utf-8") as f:
        f.write("modified content")
    mod_evts = em.poll_fim_events()
    assert len(mod_evts) == 1 and "FILE_MODIFIED" in " ".join(mod_evts[0]["evidence"])

    # Delete file -> FILE_DELETED
    os.remove(test_file)
    del_evts = em.poll_fim_events()
    assert len(del_evts) == 1 and "FILE_DELETED" in " ".join(del_evts[0]["evidence"])

    # Auth deduplication helper check
    assert em._remember_key(em._seen_auth_events, "123-4625") is True
    assert em._remember_key(em._seen_auth_events, "123-4625") is False

    # Status reports collector_status without collecting private data
    status = em.get_status()
    assert "collector_status" in status
    for name in ("process", "network", "fim", "auth", "defender_status", "defender_threats"):
        assert name in status["collector_status"]
    print("[OK] EndpointMonitor FIM (SHA-256 create/modify/delete), dedup & collector_status")


def test_database_persistence_and_audit(tmp_dir: str):
    db_path = os.path.join(tmp_dir, "audit_test.db")
    db = SecurityDatabase(db_path)

    ev = EventNormalizer.normalize({
        "id": "SYN-DB-001",
        "event_type": "LOGIN_FAILURE",
        "severity": "High",
        "hostname": "ws-01",
        "description": "Failed logon with password=NeverStoreThis",
    }, default_source="SIMULATION")
    assert db.save_event(ev) is True
    # Duplicate event ignored cleanly
    assert db.save_event(ev) is True

    # Reopen DB to prove persistence
    db2 = SecurityDatabase(db_path)
    rows = db2.get_events(limit=10, hostname="ws-01")
    assert len(rows) == 1
    assert "NeverStoreThis" not in rows[0]["description"]

    # Audit log redaction & persistence
    db2.log_audit_action(
        action="QUARANTINE_FILE",
        target="FIM_WATCH/test.bin",
        reason="Token=SecretReasonToken",
        analyst_approval="DRY_RUN",
        result="DRY_RUN_SIMULATED",
    )
    logs = db2.get_audit_logs(limit=5)
    assert len(logs) == 1
    assert "SecretReasonToken" not in logs[0]["reason"]
    print("[OK] SecurityDatabase persistence, dedup, parameterized query & secret redaction")


def test_detection_engine_positive_and_negative():
    de = DetectionEngine()

    # NEGATIVE: benign baseline events must NOT trigger suspicious rules
    benign = [
        {"id": "B1", "event_type": "NORMAL_LOGIN", "severity": "Low", "hostname": "ws-01", "description": "Normal logon"},
        {"id": "B2", "event_type": "PROCESS_SPAWN", "severity": "Low", "process_name": "notepad.exe", "file_path": "C:\\Windows\\System32\\notepad.exe"},
        {"id": "B3", "event_type": "NETWORK_CONNECTION", "severity": "Low", "process_name": "chrome.exe", "destination_ip": "142.250.1.1", "destination_port": 443},
        {"id": "B4", "event_type": "ENDPOINT_MONITOR_INITIALIZED", "severity": "Low", "description": "Init"},
    ]
    benign_dets = de.evaluate_events(benign)
    assert len(benign_dets) == 0, f"Benign events triggered false detections: {[d['detection_id'] for d in benign_dets]}"

    # POSITIVE: synthetic attack events trigger all 12 rules cleanly
    attack = [
        {"id": "E1", "event_type": "LOGIN_FAILURE", "severity": "High", "description": "Failed login", "failed_attempts": 1},
        {"id": "E2", "event_type": "LOGIN_FAILURE", "severity": "High", "description": "Failed login", "failed_attempts": 1},
        {"id": "E3", "event_type": "LOGIN_FAILURE", "severity": "High", "description": "Failed login", "failed_attempts": 3},
        {"id": "E4", "event_type": "SUSPICIOUS_LOGIN", "severity": "High", "username": "asmith", "description": "Odd login"},
        {"id": "E5", "event_type": "IMPOSSIBLE_TRAVEL", "severity": "Critical", "description": "Impossible travel 5000 miles"},
        {"id": "E6", "event_type": "MALWARE_DETECTED", "severity": "Critical", "description": "Synthetic malware test"},
        {"id": "E7", "event_type": "PROCESS_SPAWN", "severity": "Medium", "process_name": "certutil.exe", "file_path": "C:\\Temp\\certutil.exe"},
        {"id": "E8", "event_type": "POWERSHELL_ACTIVITY", "severity": "High", "process_name": "powershell.exe", "description": "PowerShell -ExecutionPolicy Bypass"},
        {"id": "E9", "event_type": "PRIVILEGED_ACTIVITY", "severity": "Critical", "description": "Added to Domain Admins"},
        {"id": "E10", "event_type": "PORT_SCAN", "severity": "Medium", "description": "Sequential port scan"},
        {"id": "E11", "event_type": "FILE_INTEGRITY_CHANGE", "severity": "Medium", "description": "FIM hash changed"},
    ]
    dets = de.evaluate_events(attack)
    ids = {d["detection_id"] for d in dets}
    expected = {f"DET-{i:03d}" for i in range(1, 13)}
    assert ids == expected, f"Expected all 12 rules, got {sorted(ids)} (missing {sorted(expected - ids)})"
    for d in dets:
        assert "false_positive_considerations" in d
        assert "recommended_investigation_steps" in d
        assert "risk_contribution" in d
    print("[OK] DetectionEngine all 12 rules positive + benign negative validation")


def test_incident_correlation():
    events = [
        # Two related events (same host + user + source_ip within 5 min)
        {"id": "C1", "timestamp": "2026-12-22T10:00:00Z", "event_type": "SUSPICIOUS_LOGIN", "severity": "High", "hostname": "ws-1", "username": "alice", "source_ip": "198.51.100.10", "description": "Login"},
        {"id": "C2", "timestamp": "2026-12-22T10:05:00Z", "event_type": "POWERSHELL_ACTIVITY", "severity": "High", "hostname": "ws-1", "username": "alice", "source_ip": "198.51.100.10", "description": "PS"},
        # Unrelated event (different host, user, IP)
        {"id": "C3", "timestamp": "2026-12-22T10:05:00Z", "event_type": "PORT_SCAN", "severity": "Medium", "hostname": "dmz-2", "username": "bob", "source_ip": "203.0.113.55", "description": "Scan"},
        # Same user but 2 hours later -> should NOT merge
        {"id": "C4", "timestamp": "2026-12-22T13:00:00Z", "event_type": "MALWARE_DETECTED", "severity": "Critical", "hostname": "ws-1", "username": "alice", "source_ip": "198.51.100.10", "description": "Malware"},
        # Baseline Low event -> ignored
        {"id": "C5", "timestamp": "2026-12-22T10:01:00Z", "event_type": "NORMAL_LOGIN", "severity": "Low", "hostname": "ws-1", "username": "alice", "source_ip": "198.51.100.10", "description": "OK"},
    ]
    incs_1 = correlate_events_deterministic(events)
    incs_2 = correlate_events_deterministic(events)
    assert len(incs_1) == 3, f"Expected 3 incidents, got {len(incs_1)}: {incs_1}"
    assert [i["incident_id"] for i in incs_1] == [i["incident_id"] for i in incs_2], "IDs must be deterministic"
    grouped = next(i for i in incs_1 if len(i["alert_ids"]) == 2)
    assert set(grouped["alert_ids"]) == {"C1", "C2"}
    assert "shared" in grouped["correlation_reason"]

    # AI correlation validation rejects malformed output & deduplicates IDs
    assert _validate_ai_correlation({"bad": True}) is None
    valid_ai = _validate_ai_correlation({
        "incidents": [
            {"incident_id": "INC-X", "alert_ids": ["A1", "A1"], "title": "T", "severity": "BAD", "risk_score": 150, "confidence": -10, "attack_pattern": "P", "summary": "S", "key_evidence": ["E"], "recommended_priority": "High"},
            {"incident_id": "INC-X", "alert_ids": ["A2"], "title": "Dup", "severity": "Low", "risk_score": 10, "confidence": 10, "attack_pattern": "P", "summary": "S", "key_evidence": [], "recommended_priority": "Low"},
        ]
    })
    assert len(valid_ai["incidents"]) == 1
    assert valid_ai["incidents"][0]["alert_ids"] == ["A1"]
    assert valid_ai["incidents"][0]["risk_score"] == 100
    assert valid_ai["incidents"][0]["confidence"] == 0
    assert valid_ai["incidents"][0]["severity"] == "Medium"
    print("[OK] IncidentCorrelator deterministic grouping, dedup & AI schema validation")


def test_risk_engine():
    # Empty -> LOW
    empty_risk = RiskEngine.calculate_risk([], [])
    assert empty_risk["overall_risk_score"] == 5 and empty_risk["risk_status"] == "LOW"

    # Many benign Low events stay LOW (no artificial inflation)
    low_events = [{"id": f"L{i}", "severity": "Low", "event_type": "NORMAL_LOGIN"} for i in range(50)]
    low_risk = RiskEngine.calculate_risk(low_events, [])
    assert low_risk["risk_status"] == "LOW", f"Benign events inflated risk: {low_risk}"

    # Reproducibility & no double-counting
    evts = [
        {"id": "R1", "severity": "High", "event_type": "POWERSHELL_ACTIVITY"},
        {"id": "R2", "severity": "Critical", "event_type": "MALWARE_DETECTED"},
    ]
    dets = DetectionEngine().evaluate_events(evts)
    r1 = RiskEngine.calculate_risk(evts, dets)
    r2 = RiskEngine.calculate_risk(evts, dets)
    assert r1 == r2
    assert r1["breakdown"]["uncorrelated_event_count"] == 0
    assert r1["risk_status"] in {"HIGH", "CRITICAL"}
    assert "baseline" in r1["explanation"]
    print(f"[OK] RiskEngine reproducible, no inflation, no double-counting (attack={r1['overall_risk_score']} [{r1['risk_status']}], benign50={low_risk['overall_risk_score']} [{low_risk['risk_status']}])")


def test_gemini_validation_and_redaction():
    minimized = _minimize_alert_context({
        "alert_id": "A1",
        "event_type": "PROCESS_SPAWN",
        "description": "ran app --password SecretABC",
        "api_key": "DO_NOT_SEND",
        "unrelated_private_field": "browser_history_xyz",
    })
    assert "unrelated_private_field" not in minimized
    assert "api_key" not in minimized
    assert "SecretABC" not in minimized["description"]

    assert validate_analysis_output("not a dict") is None
    assert validate_analysis_output({"classification": "Maybe"}) is None
    ok = validate_analysis_output({
        "classification": "suspicious",
        "severity": "high",
        "risk_score": 140,
        "threat_type": "Encoded PS",
        "confidence": 82,
        "evidence": ["flag -enc found"],
        "explanation": "Suspicious token=LeakShouldRedact",
        "recommended_actions": ["Review logs"],
    })
    assert ok is not None
    assert ok["classification"] == "Suspicious"
    assert ok["severity"] == "High"
    assert ok["risk_score"] == 100
    assert ok["ai_generated"] is True
    assert ok["execution_allowed"] is False
    assert "LeakShouldRedact" not in ok["explanation"]
    print("[OK] GeminiAnalyzer minimal context, input redaction & output validation")


def test_response_engine_security(tmp_dir: str):
    db = SecurityDatabase(os.path.join(tmp_dir, "resp_test.db"))
    fim_dir = os.path.join(tmp_dir, "fim")
    quar_dir = os.path.join(tmp_dir, "quar")
    os.makedirs(fim_dir, exist_ok=True)
    re_eng = ResponseEngine(db=db, allowed_quarantine_roots=[fim_dir], quarantine_dir=quar_dir)

    # AI-initiated execution MUST be blocked
    ai_block = re_eng.execute_action("QUARANTINE_FILE", os.path.join(fim_dir, "x.txt"), "AI said so", "APPROVED", initiated_by="GEMINI")
    assert ai_block["status"] == "BLOCKED"

    # Shell metacharacters blocked
    cmd_block = re_eng.execute_dry_run("QUARANTINE_FILE", "file.txt; rm -rf /", "Inject")
    assert cmd_block["status"] == "BLOCKED"

    # Path traversal blocked
    trav_block = re_eng.execute_action("QUARANTINE_FILE", os.path.join(fim_dir, "..", "outside.txt"), "Traversal", "APPROVED")
    assert trav_block["status"] == "BLOCKED"

    # Outside allowed roots blocked
    outside = os.path.join(tmp_dir, "outside.txt")
    with open(outside, "w", encoding="utf-8") as f:
        f.write("leave me alone")
    out_block = re_eng.execute_action("QUARANTINE_FILE", outside, "Outside root", "APPROVED")
    assert out_block["status"] == "BLOCKED"
    assert os.path.exists(outside)

    # Protected process allowlist + self PID blocked
    assert re_eng.execute_action("TERMINATE_PROCESS", "svchost.exe", "Bad", "APPROVED")["status"] == "BLOCKED"
    assert re_eng.execute_action("TERMINATE_PROCESS", str(os.getpid()), "Self", "APPROVED")["status"] == "BLOCKED"

    # Network block validation & RECOMMENDATION_ONLY marker
    assert re_eng.execute_action("PROPOSE_NETWORK_BLOCK", "not-an-ip", "Bad", "APPROVED")["status"] == "BLOCKED"
    assert re_eng.execute_action("PROPOSE_NETWORK_BLOCK", "127.0.0.1", "Loopback", "APPROVED")["status"] == "BLOCKED"
    net_rec = re_eng.execute_action("PROPOSE_NETWORK_BLOCK", "198.51.100.99", "Block C2", "APPROVED")
    assert net_rec["status"] == "RECOMMENDED" and net_rec["execution_mode"] == "RECOMMENDATION_ONLY"

    # Valid synthetic file quarantine inside allowed FIM root with SHA-256 verification
    synthetic_file = os.path.join(fim_dir, "synthetic_test.txt")
    with open(synthetic_file, "w", encoding="utf-8") as f:
        f.write("BENIGN_SYNTHETIC_QUARANTINE_TEST")
    dry = re_eng.execute_dry_run("QUARANTINE_FILE", synthetic_file, "Dry run first")
    assert dry["status"] == "DRY_RUN_SUCCESS" and os.path.exists(synthetic_file)

    qres = re_eng.execute_action("QUARANTINE_FILE", synthetic_file, "Analyst approved", "APPROVED")
    assert qres["status"] == "QUARANTINED" and qres["integrity_verified"] is True
    assert not os.path.exists(synthetic_file) and os.path.exists(qres["quarantine_path"])

    # Rejection audit logged
    rej = re_eng.execute_action("TERMINATE_PROCESS", "notepad.exe", "Reject", "REJECTED")
    assert rej["status"] == "REJECTED"

    audit_logs = db.get_audit_logs(limit=20)
    assert len(audit_logs) >= 10
    print(f"[OK] ResponseEngine security guards, SHA-256 quarantine, recommendation-only & audit ({len(audit_logs)} logs)")


def main():
    print("==================================================")
    print("SECURITY AUDIT & REGRESSION TEST SUITE (SYNTHETIC)")
    print("==================================================")
    tmp_dir = tempfile.mkdtemp(prefix="soc_audit_")
    try:
        test_privacy_redaction()
        test_event_normalizer_and_redaction()
        test_endpoint_monitor_fim_and_status(tmp_dir)
        test_database_persistence_and_audit(tmp_dir)
        test_detection_engine_positive_and_negative()
        test_incident_correlation()
        test_risk_engine()
        test_gemini_validation_and_redaction()
        test_response_engine_security(tmp_dir)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print("==================================================")
    print("[SUCCESS] ALL SECURITY AUDIT TESTS PASSED!")
    print("==================================================")


if __name__ == "__main__":
    main()
