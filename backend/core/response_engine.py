"""
Controlled Defensive Response Engine for AI SOC Analyst Platform.
Provides analyst-approved defensive containment actions (quarantine, process termination proposal, network blocking).
Strictly enforces DRY RUN by default, human approval controls, protected system allowlists, and audit logging.
"""

import os
import shutil
import hashlib
import psutil
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from backend.core.database import SecurityDatabase

# Protected Critical Operating System Processes Allowlist (Case-Insensitive)
PROTECTED_PROCESS_ALLOWLIST = {
    "system", "system idle process", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "svchost.exe", "winlogon.exe", "explorer.exe",
    "spoolsv.exe", "searchindexer.exe", "python.exe", "uvicorn.exe", "node.exe"
}

# Application Controlled Quarantine Directory
QUARANTINE_DIR = os.path.join(os.getcwd(), "backend", "quarantine")

class ResponseEngine:
    def __init__(self, db: Optional[SecurityDatabase] = None):
        self.db = db or SecurityDatabase()
        os.makedirs(QUARANTINE_DIR, exist_ok=True)

    def execute_dry_run(self, action: str, target: str, reason: str, detection_id: Optional[str] = None, incident_id: Optional[str] = None) -> Dict[str, Any]:
        """Perform a safe DRY RUN simulation without modifying system state."""
        expected_impact = self._describe_expected_impact(action, target)
        
        result_payload = {
            "status": "DRY_RUN_SUCCESS",
            "action": action,
            "target": target,
            "reason": reason,
            "detection_id": detection_id,
            "incident_id": incident_id,
            "analyst_approval": "DRY_RUN",
            "expected_impact": expected_impact,
            "execution_time": datetime.now(timezone.utc).isoformat()
        }
        
        # Log to audit database
        self.db.log_audit_action(
            action=action,
            target=target,
            reason=reason,
            analyst_approval="DRY_RUN",
            result="DRY_RUN_SIMULATED",
            detection_id=detection_id,
            incident_id=incident_id
        )
        
        return result_payload

    def execute_action(
        self,
        action: str,
        target: str,
        reason: str,
        analyst_approval: str, # Must be "APPROVED"
        detection_id: Optional[str] = None,
        incident_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Execute analyst-approved defensive response action."""
        if analyst_approval != "APPROVED":
            result_payload = {
                "status": "REJECTED",
                "action": action,
                "target": target,
                "reason": "Explicit human analyst approval was not granted.",
                "analyst_approval": analyst_approval,
                "execution_time": datetime.now(timezone.utc).isoformat()
            }
            self.db.log_audit_action(
                action=action, target=target, reason=reason,
                analyst_approval=analyst_approval, result="REJECTED",
                detection_id=detection_id, incident_id=incident_id
            )
            return result_payload

        # Handle Action Types
        try:
            if action == "QUARANTINE_FILE":
                res = self._quarantine_file(target)
            elif action == "TERMINATE_PROCESS":
                res = self._terminate_process(target)
            elif action == "PROPOSE_NETWORK_BLOCK":
                res = self._propose_network_block(target)
            elif action == "PROPOSE_ENDPOINT_ISOLATION":
                res = self._propose_endpoint_isolation(target)
            else:
                raise ValueError(f"Unsupported defensive response action: {action}")

            # Audit logging
            self.db.log_audit_action(
                action=action,
                target=target,
                reason=reason,
                analyst_approval="APPROVED",
                result=res.get("status", "SUCCESS"),
                detection_id=detection_id,
                incident_id=incident_id,
                error=res.get("error")
            )
            return res
        except Exception as e:
            err_msg = str(e)
            self.db.log_audit_action(
                action=action, target=target, reason=reason,
                analyst_approval="APPROVED", result="FAILED",
                detection_id=detection_id, incident_id=incident_id, error=err_msg
            )
            return {"status": "FAILED", "action": action, "target": target, "error": err_msg}

    def _quarantine_file(self, file_path: str) -> Dict[str, Any]:
        """Move explicitly identified file to quarantine directory without path traversal or deletion."""
        abs_path = os.path.abspath(file_path)
        
        # Path validation
        if not os.path.exists(abs_path):
            return {"status": "FAILED", "error": f"Target file does not exist: {file_path}"}
            
        if abs_path.startswith("C:\\Windows\\System32") or abs_path.startswith("C:\\Windows\\SysWOW64"):
            return {"status": "BLOCKED", "error": "Protected Windows system file cannot be quarantined."}

        # Calculate file hash before moving
        sha256 = hashlib.sha256()
        with open(abs_path, 'rb') as f:
            while chunk := f.read(8192):
                sha256.update(chunk)
        file_hash = sha256.hexdigest()

        fname = os.path.basename(abs_path)
        quarantine_dest = os.path.join(QUARANTINE_DIR, f"{file_hash[:10]}_{fname}.quarantine")

        # Move file to quarantine
        shutil.move(abs_path, quarantine_dest)

        return {
            "status": "QUARANTINED",
            "action": "QUARANTINE_FILE",
            "original_path": abs_path,
            "quarantine_path": quarantine_dest,
            "sha256_hash": file_hash,
            "message": f"File moved to controlled quarantine repository: {quarantine_dest}"
        }

    def _terminate_process(self, target_pid_or_name: str) -> Dict[str, Any]:
        """Terminate process after checking against system critical allowlist."""
        # Always block protected system process names even if not visible in process_iter
        if str(target_pid_or_name).strip().lower() in PROTECTED_PROCESS_ALLOWLIST:
            return {"status": "BLOCKED", "error": f"Process '{target_pid_or_name}' is protected in operating system allowlist."}

        pid = None
        try:
            pid = int(target_pid_or_name)
        except ValueError:
            pass

        found_proc = None
        if pid is not None:
            try:
                found_proc = psutil.Process(pid)
            except Exception:
                return {"status": "FAILED", "error": f"Process with PID {pid} not found."}
        else:
            for p in psutil.process_iter(['pid', 'name']):
                if p.info['name'] and p.info['name'].lower() == target_pid_or_name.lower():
                    found_proc = p
                    break

        if not found_proc:
            return {"status": "FAILED", "error": f"Target process '{target_pid_or_name}' not found."}

        pname = found_proc.name()
        if pname.lower() in PROTECTED_PROCESS_ALLOWLIST:
            return {"status": "BLOCKED", "error": f"Process '{pname}' is protected in operating system allowlist."}

        # Terminate safely
        found_proc.terminate()
        return {
            "status": "TERMINATED",
            "action": "TERMINATE_PROCESS",
            "pid": found_proc.pid,
            "process_name": pname,
            "message": f"Suspicious process {pname} (PID: {found_proc.pid}) terminated by analyst approval."
        }

    def _propose_network_block(self, remote_ip: str) -> Dict[str, Any]:
        return {
            "status": "RECOMMENDED",
            "action": "PROPOSE_NETWORK_BLOCK",
            "target_ip": remote_ip,
            "message": f"Controlled firewall rule recommendation generated for IP {remote_ip}."
        }

    def _propose_endpoint_isolation(self, hostname: str) -> Dict[str, Any]:
        return {
            "status": "RECOMMENDED",
            "action": "PROPOSE_ENDPOINT_ISOLATION",
            "target_hostname": hostname,
            "message": f"Host network isolation recommendation generated for asset {hostname}."
        }

    def _describe_expected_impact(self, action: str, target: str) -> str:
        if action == "QUARANTINE_FILE":
            return f"Will move target file '{target}' to quarantine directory without deletion."
        elif action == "TERMINATE_PROCESS":
            return f"Will send SIGTERM to process '{target}' after verifying system allowlist."
        elif action == "PROPOSE_NETWORK_BLOCK":
            return f"Will generate firewall block policy recommendation for IP '{target}'."
        elif action == "PROPOSE_ENDPOINT_ISOLATION":
            return f"Will generate network VLAN isolation recommendation for host '{target}'."
        return "Simulated defensive action effect."
