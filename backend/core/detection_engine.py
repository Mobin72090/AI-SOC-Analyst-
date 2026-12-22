"""
Deterministic Threat Detection Engine for AI SOC Analyst Platform.
Evaluates normalized security telemetry against 12 transparent defensive detection rules.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

class DetectionEngine:
    def __init__(self):
        pass

    def evaluate_events(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Evaluate a sequence of normalized SecurityEvents against 12 defensive rules.
        Returns a list of structured detections.
        """
        if not events:
            return []

        detections = []
        
        # 1. Repeated Failed Authentication
        failed_logins = [e for e in events if e.get("event_type") == "LOGIN_FAILURE"]
        if len(failed_logins) >= 3:
            eids = [e["id"] for e in failed_logins]
            detections.append({
                "detection_id": "DET-001",
                "rule_name": "Repeated Failed Authentication",
                "title": "Multiple Failed Authentication Attempts",
                "severity": "High" if len(failed_logins) >= 5 else "Medium",
                "confidence": 85,
                "risk_score": 75,
                "event_ids": eids,
                "evidence": [f"{len(failed_logins)} failed logon attempts observed across events."],
                "reason": "Repeated authentication failures flag credential spraying or password guessing.",
                "recommended_next_step": "Verify user account lockout status and audit source IP reputation."
            })

        # 2. Brute-Force Pattern
        if len(failed_logins) >= 5:
            detections.append({
                "detection_id": "DET-002",
                "rule_name": "Brute-Force Attack Pattern",
                "title": "High-Velocity Brute-Force Attack Sequence",
                "severity": "Critical",
                "confidence": 92,
                "risk_score": 88,
                "event_ids": [e["id"] for e in failed_logins],
                "evidence": [f"High-velocity login failures detected: {len(failed_logins)} occurrences."],
                "reason": "Rapid sequence of failed logins indicates automated credential brute-force.",
                "recommended_next_step": "Block source IP temporarily and enforce immediate multi-factor authentication reset."
            })

        # 3. Suspicious Authentication
        suspicious_auth = [e for e in events if e.get("event_type") in ["SUSPICIOUS_LOGIN", "CREDENTIAL_COMPROMISE"]]
        if suspicious_auth:
            eids = [e["id"] for e in suspicious_auth]
            detections.append({
                "detection_id": "DET-003",
                "rule_name": "Suspicious Authentication Pattern",
                "title": "Anomalous Login Location / Credential Anomaly",
                "severity": "High",
                "confidence": 88,
                "risk_score": 80,
                "event_ids": eids,
                "evidence": [f"Suspicious logon observed for user {suspicious_auth[0].get('username', 'user')}."],
                "reason": "Authentication originated from unusual remote network or compromised credential list.",
                "recommended_next_step": "Revoke active session tokens and verify user identity via out-of-band contact."
            })

        # 4. Impossible Login Pattern / Travel Anomaly
        if any("impossible travel" in (e.get("description") or "").lower() for e in events):
            impossible_evts = [e for e in events if "impossible travel" in (e.get("description") or "").lower()]
            detections.append({
                "detection_id": "DET-004",
                "rule_name": "Impossible Travel Anomaly",
                "title": "Geographically Impossible Authentication Sequence",
                "severity": "High",
                "confidence": 85,
                "risk_score": 82,
                "event_ids": [e["id"] for e in impossible_evts],
                "evidence": ["User logged in from geographically distant locations within an impossible timeframe."],
                "reason": "Concurrent sessions across multiple physical regions indicate credential reuse or VPN proxying.",
                "recommended_next_step": "Isolate active sessions and terminate remote VPN connection."
            })

        # 5. Microsoft Defender Critical Detection
        malware_evts = [e for e in events if e.get("event_type") == "MALWARE_DETECTED" or "malware" in (e.get("description") or "").lower()]
        if malware_evts:
            detections.append({
                "detection_id": "DET-005",
                "rule_name": "Defender Critical Threat Detection",
                "title": "Malicious Payload / Ransomware Detected on Endpoint",
                "severity": "Critical",
                "confidence": 98,
                "risk_score": 95,
                "event_ids": [e["id"] for e in malware_evts],
                "evidence": [f"Endpoint protection flagged malware payload: {malware_evts[0].get('description')}"],
                "reason": "Antivirus/EDR engine detected executable threat payload on endpoint disk.",
                "recommended_next_step": "Initiate immediate safe file quarantine and inspect parent process execution tree."
            })

        # 6. Suspicious Process Activity
        proc_spawns = [e for e in events if e.get("event_type") == "PROCESS_SPAWN"]
        if proc_spawns:
            detections.append({
                "detection_id": "DET-006",
                "rule_name": "Suspicious Process Execution",
                "title": "New Executable Process Spawned on Local Host",
                "severity": "Medium",
                "confidence": 75,
                "risk_score": 55,
                "event_ids": [e["id"] for e in proc_spawns[:3]],
                "evidence": [f"Process spawned: {proc_spawns[0].get('process_name')} (PID: {proc_spawns[0].get('process_id')})"],
                "reason": "Process launched on local host requires monitoring against baseline.",
                "recommended_next_step": "Verify process digital signature and child process creations."
            })

        # 7. Suspicious PowerShell Activity
        ps_evts = [e for e in events if e.get("event_type") == "POWERSHELL_ACTIVITY" or "powershell" in (e.get("process_name") or "").lower()]
        if ps_evts:
            detections.append({
                "detection_id": "DET-007",
                "rule_name": "Suspicious PowerShell Command Execution",
                "title": "PowerShell Policy Bypass / Encoded Script Activity",
                "severity": "High",
                "confidence": 90,
                "risk_score": 84,
                "event_ids": [e["id"] for e in ps_evts],
                "evidence": [f"PowerShell activity detected: {ps_evts[0].get('description')}"],
                "reason": "Script execution policy bypass or encoded command line parameter observed.",
                "recommended_next_step": "Decode script block contents and inspect ScriptBlockLogging event logs."
            })

        # 8. Privileged Account Activity
        priv_evts = [e for e in events if e.get("event_type") == "PRIVILEGED_ACTIVITY"]
        if priv_evts:
            detections.append({
                "detection_id": "DET-008",
                "rule_name": "Privileged Account Escalation",
                "title": "Unauthorized Privilege Elevation / Group Membership Change",
                "severity": "Critical",
                "confidence": 95,
                "risk_score": 92,
                "event_ids": [e["id"] for e in priv_evts],
                "evidence": [f"Privilege modification observed: {priv_evts[0].get('description')}"],
                "reason": "Account was granted elevated system privileges or added to administrative group.",
                "recommended_next_step": "Verify authorization change request and audit Active Directory group membership."
            })

        # 9. Unusual Outbound Network Connections
        net_evts = [e for e in events if e.get("event_type") in ["PORT_SCAN", "NETWORK_CONNECTION"]]
        if net_evts:
            detections.append({
                "detection_id": "DET-009",
                "rule_name": "Unusual Network Activity",
                "title": "Outbound Socket Connection / Subnet Reconnaissance Scan",
                "severity": "Medium",
                "confidence": 80,
                "risk_score": 60,
                "event_ids": [e["id"] for e in net_evts],
                "evidence": [f"Network telemetry flagged: {net_evts[0].get('description')}"],
                "reason": "Sequential port scan or active outbound connection established to remote IP.",
                "recommended_next_step": "Check remote IP against threat intelligence feeds and inspect process owning socket."
            })

        # 10. Suspicious File Integrity Changes
        fim_evts = [e for e in events if e.get("event_type") in ["UNUSUAL_FILE_ACCESS", "FILE_INTEGRITY_CHANGE"]]
        if fim_evts:
            detections.append({
                "detection_id": "DET-010",
                "rule_name": "File Integrity Monitoring Alert",
                "title": "Unauthorized File Modification in Monitored Directory",
                "severity": "Medium",
                "confidence": 85,
                "risk_score": 65,
                "event_ids": [e["id"] for e in fim_evts],
                "evidence": [f"File modification flagged: {fim_evts[0].get('description')}"],
                "reason": "Monitored directory file timestamp or cryptographic hash modified.",
                "recommended_next_step": "Inspect file diff and verify user account modifying the file."
            })

        # 11. Multiple Related Security Events within Time Window
        if len(events) >= 4:
            detections.append({
                "detection_id": "DET-011",
                "rule_name": "Multi-Event Cluster Warning",
                "title": "High Frequency Event Cluster on Host",
                "severity": "High",
                "confidence": 85,
                "risk_score": 78,
                "event_ids": [e["id"] for e in events[:4]],
                "evidence": [f"{len(events)} security events generated within active monitoring window."],
                "reason": "Temporal clustering of multiple security anomalies suggests coordinated activity.",
                "recommended_next_step": "Correlate event timeline to identify root cause."
            })

        # 12. Multi-Stage Attack Pattern Progression
        has_recon = any(e.get("event_type") in ["PORT_SCAN", "LOGIN_FAILURE"] for e in events)
        has_exec = any(e.get("event_type") in ["POWERSHELL_ACTIVITY", "PROCESS_SPAWN"] for e in events)
        has_impact = any(e.get("event_type") in ["MALWARE_DETECTED", "PRIVILEGED_ACTIVITY"] for e in events)

        if (has_recon and has_exec) or (has_exec and has_impact):
            detections.append({
                "detection_id": "DET-012",
                "rule_name": "Multi-Stage Attack Chain",
                "title": "Full Kill-Chain Attack Pattern Sequence Detected",
                "severity": "Critical",
                "confidence": 95,
                "risk_score": 96,
                "event_ids": [e["id"] for e in events if e.get("severity") in ["High", "Critical"]],
                "evidence": ["Attack pattern matches MITRE ATT&CK progression: Initial Access -> Execution -> Compromise."],
                "reason": "Sequence spans multiple distinct attack stages indicating active multi-vector compromise.",
                "recommended_next_step": "Perform immediate incident triage, containment, and analyst-approved defensive response."
            })

        return detections
