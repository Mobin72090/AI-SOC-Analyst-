"""
Deterministic Threat Detection Engine for AI SOC Analyst Platform.
Evaluates normalized security telemetry against 12 transparent defensive detection rules.
Designed to avoid false-positive inflation on benign baseline events.
"""

from typing import List, Dict, Any

# Living-off-the-land / commonly abused execution binaries
_NOTABLE_BINARIES = {
    "certutil.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe",
    "wscript.exe", "cscript.exe", "bitsadmin.exe", "schtasks.exe",
}
_SUSPICIOUS_PATH_MARKERS = ("\\temp\\", "/temp/", "\\downloads\\", "/downloads/", "\\appdata\\local\\temp\\")
_NOTABLE_REMOTE_PORTS = {4444, 5555, 6667, 1337, 31337, 9001, 8081}
_BASELINE_EVENT_TYPES = {"NORMAL_LOGIN", "LOGIN_SUCCESS", "ENDPOINT_MONITOR_INITIALIZED", "CONFIGURATION_CHANGE"}


def _norm_type(event: Dict[str, Any]) -> str:
    return str(event.get("event_type") or "").strip().upper().replace(" ", "_")


def _eid(event: Dict[str, Any]) -> str:
    return str(event.get("id") or event.get("event_id") or event.get("alert_id") or "UNKNOWN")


def _desc_lower(event: Dict[str, Any]) -> str:
    return str(event.get("description") or "").lower()


def _cmd_lower(event: Dict[str, Any]) -> str:
    cmd = str(event.get("command_line") or "")
    if not cmd:
        for ev in event.get("evidence") or []:
            if isinstance(ev, str) and ev.lower().startswith("command line:"):
                cmd = ev
                break
    return cmd.lower()


def _is_suspicious_process(event: Dict[str, Any]) -> bool:
    etype = _norm_type(event)
    if etype == "SUSPICIOUS_PROCESS":
        return True
    if etype != "PROCESS_SPAWN":
        return False
    pname = str(event.get("process_name") or "").lower()
    fpath = str(event.get("file_path") or event.get("executable_path") or "").lower()
    sev = str(event.get("severity") or "").capitalize()
    cmd = _cmd_lower(event)
    return (
        sev in {"High", "Critical"}
        or pname in _NOTABLE_BINARIES
        or any(marker in fpath for marker in _SUSPICIOUS_PATH_MARKERS)
        or any(tok in cmd for tok in ["bypass", "-enc", "downloadstring", "frombase64string"])
    )


def _is_suspicious_powershell(event: Dict[str, Any]) -> bool:
    etype = _norm_type(event)
    if etype == "POWERSHELL_ACTIVITY":
        return True
    pname = str(event.get("process_name") or "").lower()
    desc = _desc_lower(event)
    cmd = _cmd_lower(event)
    ps_mentioned = "powershell" in pname or "pwsh" in pname or "powershell" in desc
    if not ps_mentioned:
        return False
    return any(tok in (desc + " " + cmd) for tok in ["bypass", "-enc", "encoded", "downloadstring", "frombase64string", "hidden"])


def _is_unusual_network(event: Dict[str, Any], remote_ips_by_proc: Dict[str, set]) -> bool:
    etype = _norm_type(event)
    if etype in {"PORT_SCAN", "NETWORK_SCAN"}:
        return True
    if etype != "NETWORK_CONNECTION":
        return False
    sev = str(event.get("severity") or "").capitalize()
    dport = event.get("destination_port")
    pname = str(event.get("process_name") or "").lower()
    if sev in {"High", "Critical"}:
        return True
    if isinstance(dport, int) and dport in _NOTABLE_REMOTE_PORTS:
        return True
    if pname and len(remote_ips_by_proc.get(pname, set())) >= 10:
        return True
    return False


class DetectionEngine:
    """Evaluates normalized SecurityEvents against 12 deterministic detection rules."""

    def evaluate_events(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not events:
            return []

        detections: List[Dict[str, Any]] = []

        # Precompute outbound remote IP fan-out per process for DET-009
        remote_ips_by_proc: Dict[str, set] = {}
        for e in events:
            if _norm_type(e) == "NETWORK_CONNECTION" and e.get("process_name") and e.get("destination_ip"):
                key = str(e["process_name"]).lower()
                remote_ips_by_proc.setdefault(key, set()).add(str(e["destination_ip"]))

        # DET-001: Repeated Failed Authentication
        failed_logins = [e for e in events if _norm_type(e) in {"LOGIN_FAILURE", "FAILED_LOGIN"}]
        failed_attempt_total = sum(
            max(1, int(e.get("failed_attempts") or 1)) if str(e.get("failed_attempts") or "").isdigit() else 1
            for e in failed_logins
        )
        if failed_attempt_total >= 3:
            detections.append({
                "detection_id": "DET-001",
                "rule_name": "Repeated Failed Authentication",
                "title": "Multiple Failed Authentication Attempts",
                "severity": "High" if failed_attempt_total >= 5 else "Medium",
                "confidence": 85,
                "risk_score": 70 if failed_attempt_total >= 5 else 48,
                "risk_contribution": 18 if failed_attempt_total >= 5 else 10,
                "trigger_conditions": "At least 3 failed authentication events (or cumulative failed_attempts >= 3).",
                "false_positive_considerations": "User mistyping password or expired cached service credentials.",
                "event_ids": [_eid(e) for e in failed_logins],
                "evidence": [f"{failed_attempt_total} failed logon attempt(s) across {len(failed_logins)} event(s)."],
                "reason": "Repeated authentication failures may indicate password guessing or misconfigured credentials.",
                "recommended_next_step": "Verify account lockout status and review source IP reputation.",
                "recommended_investigation_steps": [
                    "Check whether failures targeted one account or multiple accounts.",
                    "Confirm source IP ownership and check for any subsequent successful login.",
                ],
            })

        # DET-002: Brute-Force Pattern
        if failed_attempt_total >= 5:
            detections.append({
                "detection_id": "DET-002",
                "rule_name": "Brute-Force Attack Pattern",
                "title": "High-Velocity Brute-Force Authentication Pattern",
                "severity": "Critical",
                "confidence": 90,
                "risk_score": 86,
                "risk_contribution": 24,
                "trigger_conditions": "Cumulative failed authentication attempts >= 5 within the evaluated batch.",
                "false_positive_considerations": "Automated test suites, stale mobile mail clients, or misconfigured scheduled tasks.",
                "event_ids": [_eid(e) for e in failed_logins],
                "evidence": [f"High volume of failed logins observed: {failed_attempt_total} attempts."],
                "reason": "Sustained failed logins are consistent with automated brute-force or password spraying.",
                "recommended_next_step": "Review source IP for rate-limiting or temporary block proposal and verify MFA.",
                "recommended_investigation_steps": [
                    "Inspect authentication source logs for timing regularity.",
                    "Check for privilege or password-reset events immediately afterward.",
                ],
            })

        # DET-003: Suspicious Authentication
        suspicious_auth = [e for e in events if _norm_type(e) in {"SUSPICIOUS_LOGIN", "CREDENTIAL_COMPROMISE"}]
        if suspicious_auth:
            user = suspicious_auth[0].get("username") or "unknown"
            detections.append({
                "detection_id": "DET-003",
                "rule_name": "Suspicious Authentication Pattern",
                "title": "Anomalous Login or Credential Event",
                "severity": "High",
                "confidence": 88,
                "risk_score": 78,
                "risk_contribution": 20,
                "trigger_conditions": "Event type is SUSPICIOUS_LOGIN or CREDENTIAL_COMPROMISE.",
                "false_positive_considerations": "Authorized employee travel, corporate VPN egress changes, or IP geolocation inaccuracy.",
                "event_ids": [_eid(e) for e in suspicious_auth],
                "evidence": [f"Suspicious authentication observed for user '{user}'."],
                "reason": "Authentication originated from an unusual network context or flagged credential telemetry.",
                "recommended_next_step": "Verify user identity out-of-band and review active session tokens.",
                "recommended_investigation_steps": [
                    "Confirm with the user whether the logon time and IP are expected.",
                    "Audit recent SSO or VPN session history.",
                ],
            })

        # DET-004: Impossible Travel Anomaly
        impossible_evts = [
            e for e in events
            if _norm_type(e) == "IMPOSSIBLE_TRAVEL" or "impossible travel" in _desc_lower(e)
        ]
        if impossible_evts:
            detections.append({
                "detection_id": "DET-004",
                "rule_name": "Impossible Travel Anomaly",
                "title": "Geographically Impossible Authentication Sequence",
                "severity": "High",
                "confidence": 84,
                "risk_score": 80,
                "risk_contribution": 20,
                "trigger_conditions": "Event type is IMPOSSIBLE_TRAVEL or description reports impossible travel.",
                "false_positive_considerations": "Dual VPN tunnels, mobile carrier NAT routing, or corporate proxy exit nodes.",
                "event_ids": [_eid(e) for e in impossible_evts],
                "evidence": ["Authentication events indicate geographically distant logins in a short window."],
                "reason": "Concurrent sessions from distant locations can indicate credential sharing or replay.",
                "recommended_next_step": "Verify VPN/proxy usage and consider revoking active sessions pending review.",
                "recommended_investigation_steps": [
                    "Compare user-agent strings and device IDs across both logins.",
                    "Check whether either IP belongs to a known corporate VPN.",
                ],
            })

        # DET-005: Microsoft Defender / Malware Detection
        malware_evts = [
            e for e in events
            if _norm_type(e) == "MALWARE_DETECTED" or "malware" in _desc_lower(e)
        ]
        if malware_evts:
            detections.append({
                "detection_id": "DET-005",
                "rule_name": "Defender Critical Threat Detection",
                "title": "Malware / Malicious Payload Reported by Endpoint Protection",
                "severity": "Critical",
                "confidence": 95,
                "risk_score": 94,
                "risk_contribution": 32,
                "trigger_conditions": "Event type is MALWARE_DETECTED or description references malware detection.",
                "false_positive_considerations": "Security research tools, EICAR test files, or unsigned internal utilities.",
                "event_ids": [_eid(e) for e in malware_evts],
                "evidence": [f"Endpoint protection reported: {malware_evts[0].get('description')}"],
                "reason": "Antivirus/Defender telemetry reported a malicious payload or threat event on the host.",
                "recommended_next_step": "Verify whether Defender already quarantined the file; review parent process tree.",
                "recommended_investigation_steps": [
                    "Confirm Defender remediation status (Event ID 1117 vs 1116).",
                    "Inspect process ancestry and file SHA-256 hash before any manual containment.",
                ],
            })

        # DET-006: Suspicious Process Activity (only genuinely suspicious indicators — no benign noise)
        suspicious_procs = [e for e in events if _is_suspicious_process(e)]
        if suspicious_procs:
            first = suspicious_procs[0]
            detections.append({
                "detection_id": "DET-006",
                "rule_name": "Suspicious Process Execution",
                "title": "Suspicious Process or LOLBin Execution Detected",
                "severity": "High" if any(str(e.get("severity")).capitalize() in {"High", "Critical"} for e in suspicious_procs) else "Medium",
                "confidence": 78,
                "risk_score": 64,
                "risk_contribution": 15,
                "trigger_conditions": "Process launched from temp/downloads path, matches LOLBin list, carries suspicious flags, or marked High/Critical.",
                "false_positive_considerations": "Software installers, administrative scripts, or updater binaries running from temp folders.",
                "event_ids": [_eid(e) for e in suspicious_procs[:10]],
                "evidence": [f"Flagged process: {first.get('process_name') or 'unknown'} (PID: {first.get('process_id')})"],
                "reason": "Execution characteristics deviate from normal baseline process behavior.",
                "recommended_next_step": "Verify binary digital signature, hash, and parent process lineage.",
                "recommended_investigation_steps": [
                    "Inspect redacted command-line flags and file path.",
                    "Confirm whether software deployment was authorized.",
                ],
            })

        # DET-007: Suspicious PowerShell Activity
        ps_evts = [e for e in events if _is_suspicious_powershell(e)]
        if ps_evts:
            detections.append({
                "detection_id": "DET-007",
                "rule_name": "Suspicious PowerShell Command Execution",
                "title": "PowerShell Policy Bypass / Encoded Script Activity",
                "severity": "High",
                "confidence": 88,
                "risk_score": 82,
                "risk_contribution": 22,
                "trigger_conditions": "PowerShell event containing bypass, encoded, hidden, downloadstring, or base64 indicators.",
                "false_positive_considerations": "IT automation scripts, configuration management, or developer build helpers.",
                "event_ids": [_eid(e) for e in ps_evts],
                "evidence": [f"PowerShell indicator observed: {ps_evts[0].get('description')}"],
                "reason": "Encoded or policy-bypass PowerShell flags are frequently used to evade script restrictions.",
                "recommended_next_step": "Review PowerShell ScriptBlock logs (Event ID 4104) under authorized access.",
                "recommended_investigation_steps": [
                    "Verify the user account and parent process that spawned PowerShell.",
                    "Check for outbound network connections or dropped files shortly afterward.",
                ],
            })

        # DET-008: Privileged Account Activity
        priv_evts = [e for e in events if _norm_type(e) in {"PRIVILEGED_ACTIVITY", "PRIVILEGE_ESCALATION"}]
        if priv_evts:
            detections.append({
                "detection_id": "DET-008",
                "rule_name": "Privileged Account Escalation",
                "title": "Privileged Group or Elevation Activity Observed",
                "severity": "Critical",
                "confidence": 92,
                "risk_score": 90,
                "risk_contribution": 28,
                "trigger_conditions": "Event type is PRIVILEGED_ACTIVITY or PRIVILEGE_ESCALATION.",
                "false_positive_considerations": "Approved IT change requests, onboarding, or temporary break-glass elevation.",
                "event_ids": [_eid(e) for e in priv_evts],
                "evidence": [f"Privilege event: {priv_evts[0].get('description')}"],
                "reason": "Changes to privileged groups or rights significantly expand potential blast radius.",
                "recommended_next_step": "Confirm change-ticket authorization and audit group membership history.",
                "recommended_investigation_steps": [
                    "Identify who granted the privilege and which account received it.",
                    "Verify whether the elevation followed suspicious logon or execution activity.",
                ],
            })

        # DET-009: Unusual Network Activity (only scans, notable ports, high fan-out, or High/Critical)
        net_evts = [e for e in events if _is_unusual_network(e, remote_ips_by_proc)]
        if net_evts:
            detections.append({
                "detection_id": "DET-009",
                "rule_name": "Unusual Network Activity",
                "title": "Port Scan or Suspicious Outbound Connection",
                "severity": "Medium",
                "confidence": 76,
                "risk_score": 60,
                "risk_contribution": 14,
                "trigger_conditions": "PORT_SCAN/NETWORK_SCAN event, notable non-standard remote port, >=10 distinct remote IPs from one process, or High/Critical severity.",
                "false_positive_considerations": "Authorized network scanners, browsers/CDNs using many IPs, or developer services on alternate ports.",
                "event_ids": [_eid(e) for e in net_evts[:10]],
                "evidence": [f"Network indicator: {net_evts[0].get('description')}"],
                "reason": "Observed network activity suggests scanning or connections to non-standard endpoints.",
                "recommended_next_step": "Validate owning process and check remote IP/port reputation.",
                "recommended_investigation_steps": [
                    "Confirm whether the destination IP is internal or an expected cloud endpoint.",
                    "Inspect whether the owning process was recently launched or flagged.",
                ],
            })

        # DET-010: File Integrity Monitoring Alert
        fim_evts = [
            e for e in events
            if _norm_type(e) in {"UNUSUAL_FILE_ACCESS", "FILE_INTEGRITY_CHANGE", "MASS_FILE_ACCESS"}
        ]
        if fim_evts:
            detections.append({
                "detection_id": "DET-010",
                "rule_name": "File Integrity Monitoring Alert",
                "title": "File Creation, Modification, Deletion, or Mass Access",
                "severity": "High" if _norm_type(fim_evts[0]) == "MASS_FILE_ACCESS" else "Medium",
                "confidence": 82,
                "risk_score": 64,
                "risk_contribution": 14,
                "trigger_conditions": "FIM change (created, hash-modified, deleted) or unusual/mass file access event.",
                "false_positive_considerations": "Planned file updates, backups, or analyst test files dropped into FIM_WATCH.",
                "event_ids": [_eid(e) for e in fim_evts[:10]],
                "evidence": [f"File integrity event: {fim_evts[0].get('description')}"],
                "reason": "Monitored file state or hash changed relative to the established baseline.",
                "recommended_next_step": "Inspect SHA-256 hash change and verify the user/process responsible.",
                "recommended_investigation_steps": [
                    "Check if the file change aligns with an authorized task.",
                    "Compare previous and current SHA-256 digests in the event evidence.",
                ],
            })

        # DET-011: Multi-Event Security Cluster (counts ONLY non-baseline notable events)
        notable_events = [
            e for e in events
            if _norm_type(e) not in _BASELINE_EVENT_TYPES
            and str(e.get("severity") or "").capitalize() in {"Medium", "High", "Critical"}
        ]
        if len(notable_events) >= 4:
            detections.append({
                "detection_id": "DET-011",
                "rule_name": "Multi-Event Cluster Warning",
                "title": "High-Frequency Cluster of Notable Security Events",
                "severity": "High",
                "confidence": 80,
                "risk_score": 72,
                "risk_contribution": 12,
                "trigger_conditions": "At least 4 Medium/High/Critical non-baseline security events in the active window.",
                "false_positive_considerations": "System patching, enterprise software rollouts, or synthetic attack scenarios.",
                "event_ids": [_eid(e) for e in notable_events[:10]],
                "evidence": [f"{len(notable_events)} notable (Medium+) security events observed in the active window."],
                "reason": "Clustering of multiple notable events may indicate coordinated or cascading activity.",
                "recommended_next_step": "Correlate timeline by host, user, and source IP to isolate root cause.",
                "recommended_investigation_steps": [
                    "Determine whether events share a common hostname, user, or source IP.",
                    "Group related events into an incident before prioritizing response.",
                ],
            })

        # DET-012: Multi-Stage Attack Chain (requires >= 2 distinct genuine suspicious stages)
        matched_ids = {d["detection_id"] for d in detections}
        has_recon_or_access = bool(matched_ids & {"DET-001", "DET-002", "DET-003", "DET-004", "DET-009"})
        has_exec = bool(matched_ids & {"DET-006", "DET-007"})
        has_impact = bool(matched_ids & {"DET-005", "DET-008", "DET-010"})
        stage_count = sum([has_recon_or_access, has_exec, has_impact])

        if stage_count >= 2 and (has_exec or has_impact):
            chain_events = [
                e for e in events
                if _norm_type(e) not in _BASELINE_EVENT_TYPES
                and str(e.get("severity") or "").capitalize() in {"High", "Critical"}
            ]
            stages_label = []
            if has_recon_or_access:
                stages_label.append("Recon/Access")
            if has_exec:
                stages_label.append("Execution")
            if has_impact:
                stages_label.append("Impact/Privilege")
            detections.append({
                "detection_id": "DET-012",
                "rule_name": "Multi-Stage Attack Chain",
                "title": "Multi-Stage Attack Pattern Sequence Detected",
                "severity": "Critical",
                "confidence": 90,
                "risk_score": 92,
                "risk_contribution": 18,
                "trigger_conditions": "At least 2 distinct suspicious kill-chain stages triggered across active detections (including Execution or Impact).",
                "false_positive_considerations": "Coincidental unrelated events across different hosts; verify host/user/IP linkage.",
                "event_ids": [_eid(e) for e in chain_events[:10]],
                "evidence": [f"Triggered stages: {' -> '.join(stages_label)}"],
                "reason": "Activity spans multiple distinct threat stages consistent with a multi-step compromise attempt.",
                "recommended_next_step": "Perform incident triage to confirm whether detections belong to one correlated attack.",
                "recommended_investigation_steps": [
                    "Verify shared hostname, user, or source IP across stages before escalating.",
                    "Use human-approved dry-run containment if compromise is corroborated.",
                ],
            })

        return detections
