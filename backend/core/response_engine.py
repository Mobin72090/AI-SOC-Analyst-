"""
Controlled Defensive Response Engine for AI SOC Analyst Platform.
Provides analyst-approved defensive containment actions:
- QUARANTINE_FILE (OPERATIONAL - restricted to allowed directories, SHA-256 verified, no deletion)
- TERMINATE_PROCESS (OPERATIONAL - protected allowlist & self/parent/system PID guard)
- PROPOSE_NETWORK_BLOCK (RECOMMENDATION_ONLY - does not modify system firewall)
- PROPOSE_ENDPOINT_ISOLATION (RECOMMENDATION_ONLY - does not modify network interfaces)

Safety guarantees:
- DRY RUN by default.
- Zero arbitrary shell or PowerShell execution.
- Explicit human analyst authorization required (AI/automated callers blocked).
- Every decision (dry-run, approved, rejected, blocked, failed) written to audit_logs.
"""

import os
import re
import shutil
import hashlib
import ipaddress
import psutil
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from backend.config import FIM_WATCH_DIRECTORY
from backend.core.database import SecurityDatabase
from backend.core.privacy import redact_text

# Protected Critical Operating System & Runtime Processes Allowlist (Case-Insensitive)
PROTECTED_PROCESS_ALLOWLIST = {
    "system", "system idle process", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "svchost.exe", "winlogon.exe", "explorer.exe",
    "spoolsv.exe", "searchindexer.exe", "python.exe", "uvicorn.exe", "node.exe",
    "code.exe", "conhost.exe", "dwm.exe", "registry", "fontdrvhost.exe",
}

# Protected Windows system directory prefixes (normalized lowercase)
_PROTECTED_PATH_PREFIXES = (
    "c:\\windows",
    "c:\\program files",
    "c:\\program files (x86)",
    "/bin",
    "/sbin",
    "/usr",
    "/etc",
    "/system",
)

# Disallowed caller identities (prevents AI/automated text from triggering actions)
_DISALLOWED_INITIATORS = {"gemini", "ai", "llm", "model", "auto", "automated", "bot"}

# Shell metacharacters rejected in targets
_UNSAFE_TARGET_CHARS = re.compile(r"[;&|`$<>]")

# Application Controlled Quarantine Directory
QUARANTINE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "quarantine")


def _sha256_file(path: str) -> str:
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(8192):
            sha256.update(chunk)
    return sha256.hexdigest()


class ResponseEngine:
    def __init__(
        self,
        db: Optional[SecurityDatabase] = None,
        allowed_quarantine_roots: Optional[List[str]] = None,
        quarantine_dir: Optional[str] = None,
    ):
        self.db = db or SecurityDatabase()
        self.quarantine_dir = os.path.abspath(quarantine_dir or QUARANTINE_DIR)
        os.makedirs(self.quarantine_dir, exist_ok=True)

        if allowed_quarantine_roots is not None:
            roots = allowed_quarantine_roots
        else:
            env_roots = os.getenv("QUARANTINE_ALLOWED_ROOTS", "")
            roots = [r.strip() for r in env_roots.split(",") if r.strip()] if env_roots else [FIM_WATCH_DIRECTORY]
        self.allowed_quarantine_roots = [os.path.realpath(os.path.abspath(r)) for r in roots]

    def _validate_target(self, target: Any) -> Optional[str]:
        if not isinstance(target, str) or not target.strip():
            return "Target must be a non-empty string."
        if "\x00" in target:
            return "Target contains invalid null byte."
        if _UNSAFE_TARGET_CHARS.search(target):
            return "Target contains disallowed shell metacharacters."
        return None

    def _is_within_allowed_roots(self, real_path: str) -> bool:
        for root in self.allowed_quarantine_roots:
            try:
                if os.path.commonpath([real_path, root]) == root and real_path != root:
                    return True
            except ValueError:
                continue
        return False

    def execute_dry_run(
        self,
        action: str,
        target: str,
        reason: str,
        detection_id: Optional[str] = None,
        incident_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Perform a safe DRY RUN simulation without modifying system state."""
        safe_target = redact_text(str(target or ""))
        safe_reason = redact_text(str(reason or "Dry run analyst simulation"))

        target_err = self._validate_target(target)
        if target_err:
            self.db.log_audit_action(
                action=action,
                target=safe_target,
                reason=safe_reason,
                analyst_approval="DRY_RUN",
                result="BLOCKED",
                detection_id=detection_id,
                incident_id=incident_id,
                error=target_err,
            )
            return {
                "status": "BLOCKED",
                "action": action,
                "target": safe_target,
                "error": target_err,
                "analyst_approval": "DRY_RUN",
                "execution_time": datetime.now(timezone.utc).isoformat(),
            }

        expected_impact = self._describe_expected_impact(action, safe_target)
        execution_mode = (
            "RECOMMENDATION_ONLY"
            if action in {"PROPOSE_NETWORK_BLOCK", "PROPOSE_ENDPOINT_ISOLATION"}
            else "CONTROLLED_OPERATIONAL"
        )

        result_payload = {
            "status": "DRY_RUN_SUCCESS",
            "action": action,
            "target": safe_target,
            "reason": safe_reason,
            "detection_id": detection_id,
            "incident_id": incident_id,
            "analyst_approval": "DRY_RUN",
            "execution_mode": execution_mode,
            "expected_impact": expected_impact,
            "execution_time": datetime.now(timezone.utc).isoformat(),
        }

        self.db.log_audit_action(
            action=action,
            target=safe_target,
            reason=safe_reason,
            analyst_approval="DRY_RUN",
            result="DRY_RUN_SIMULATED",
            detection_id=detection_id,
            incident_id=incident_id,
        )
        return result_payload

    def execute_action(
        self,
        action: str,
        target: str,
        reason: str,
        analyst_approval: str,  # Must be "APPROVED"
        detection_id: Optional[str] = None,
        incident_id: Optional[str] = None,
        initiated_by: str = "ANALYST",
    ) -> Dict[str, Any]:
        """Execute analyst-approved defensive response action with strict guards."""
        safe_target = redact_text(str(target or ""))
        safe_reason = redact_text(str(reason or "Analyst defensive decision"))

        # Block automated or AI-originated execution requests unconditionally
        if str(initiated_by or "").strip().lower() in _DISALLOWED_INITIATORS:
            err = "AI or automated callers are strictly prohibited from executing response actions."
            self.db.log_audit_action(
                action=action,
                target=safe_target,
                reason=safe_reason,
                analyst_approval="BLOCKED_AI_INITIATED",
                result="BLOCKED",
                detection_id=detection_id,
                incident_id=incident_id,
                error=err,
            )
            return {
                "status": "BLOCKED",
                "action": action,
                "target": safe_target,
                "error": err,
                "execution_time": datetime.now(timezone.utc).isoformat(),
            }

        # Require explicit human approval
        if analyst_approval != "APPROVED":
            result_payload = {
                "status": "REJECTED",
                "action": action,
                "target": safe_target,
                "reason": "Explicit human analyst approval was not granted.",
                "analyst_approval": analyst_approval,
                "execution_time": datetime.now(timezone.utc).isoformat(),
            }
            self.db.log_audit_action(
                action=action,
                target=safe_target,
                reason=safe_reason,
                analyst_approval=analyst_approval,
                result="REJECTED",
                detection_id=detection_id,
                incident_id=incident_id,
            )
            return result_payload

        # Validate target string
        target_err = self._validate_target(target)
        if target_err:
            self.db.log_audit_action(
                action=action,
                target=safe_target,
                reason=safe_reason,
                analyst_approval="APPROVED",
                result="BLOCKED",
                detection_id=detection_id,
                incident_id=incident_id,
                error=target_err,
            )
            return {
                "status": "BLOCKED",
                "action": action,
                "target": safe_target,
                "error": target_err,
                "execution_time": datetime.now(timezone.utc).isoformat(),
            }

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

            self.db.log_audit_action(
                action=action,
                target=safe_target,
                reason=safe_reason,
                analyst_approval="APPROVED",
                result=res.get("status", "SUCCESS"),
                detection_id=detection_id,
                incident_id=incident_id,
                error=res.get("error"),
            )
            return res
        except Exception as e:
            err_msg = redact_text(str(e))
            self.db.log_audit_action(
                action=action,
                target=safe_target,
                reason=safe_reason,
                analyst_approval="APPROVED",
                result="FAILED",
                detection_id=detection_id,
                incident_id=incident_id,
                error=err_msg,
            )
            return {"status": "FAILED", "action": action, "target": safe_target, "error": err_msg}

    def _quarantine_file(self, file_path: str) -> Dict[str, Any]:
        """Move explicitly approved file inside allowed roots to quarantine with SHA-256 verification."""
        if ".." in file_path.replace("\\", "/").split("/"):
            return {"status": "BLOCKED", "error": "Path traversal sequences ('..') are not permitted."}

        abs_path = os.path.abspath(file_path)

        # Reject symlinks before resolving
        if os.path.islink(abs_path):
            return {"status": "BLOCKED", "error": "Symlinks cannot be quarantined."}

        real_path = os.path.realpath(abs_path)
        lower_path = real_path.lower()

        if any(lower_path.startswith(prefix) for prefix in _PROTECTED_PATH_PREFIXES):
            return {"status": "BLOCKED", "error": "Protected operating system file cannot be quarantined."}

        if not self._is_within_allowed_roots(real_path):
            return {
                "status": "BLOCKED",
                "error": (
                    "Quarantine restricted to approved watch directories only "
                    f"({', '.join(self.allowed_quarantine_roots)})."
                ),
            }

        if not os.path.exists(real_path):
            return {"status": "FAILED", "error": f"Target file does not exist: {file_path}"}

        if not os.path.isfile(real_path):
            return {"status": "BLOCKED", "error": "Only regular files can be quarantined (not directories)."}

        # Calculate SHA-256 identity before moving
        pre_hash = _sha256_file(real_path)
        fname = os.path.basename(real_path)
        timestamp_tag = int(datetime.now(timezone.utc).timestamp())
        quarantine_dest = os.path.join(
            self.quarantine_dir,
            f"{pre_hash[:12]}_{timestamp_tag}_{fname}.quarantine",
        )

        # Verify destination stays strictly inside quarantine_dir
        if os.path.commonpath([os.path.abspath(quarantine_dest), self.quarantine_dir]) != self.quarantine_dir:
            return {"status": "BLOCKED", "error": "Computed quarantine path escaped quarantine directory."}

        shutil.move(real_path, quarantine_dest)

        # Verify file integrity after moving
        post_hash = _sha256_file(quarantine_dest)
        if pre_hash != post_hash:
            return {
                "status": "FAILED",
                "error": "SHA-256 verification mismatch after quarantine move.",
                "quarantine_path": quarantine_dest,
            }

        return {
            "status": "QUARANTINED",
            "action": "QUARANTINE_FILE",
            "execution_mode": "CONTROLLED_OPERATIONAL",
            "original_path": real_path,
            "quarantine_path": quarantine_dest,
            "sha256_hash": post_hash,
            "integrity_verified": True,
            "message": f"File moved to controlled quarantine and SHA-256 verified: {quarantine_dest}",
        }

    def _terminate_process(self, target_pid_or_name: str) -> Dict[str, Any]:
        """Terminate process after checking against critical allowlist and self/system PIDs."""
        target_clean = target_pid_or_name.strip()

        # Always block protected system process names even if not visible in process_iter
        if target_clean.lower() in PROTECTED_PROCESS_ALLOWLIST:
            return {
                "status": "BLOCKED",
                "error": f"Process '{target_clean}' is protected in operating system allowlist.",
            }

        pid = None
        try:
            pid = int(target_clean)
        except ValueError:
            pid = None

        found_proc = None
        if pid is not None:
            if pid <= 4 or pid == os.getpid() or pid == os.getppid():
                return {"status": "BLOCKED", "error": f"PID {pid} is a protected system or application process."}
            try:
                found_proc = psutil.Process(pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                return {"status": "FAILED", "error": f"Process with PID {pid} not found or inaccessible."}
        else:
            for p in psutil.process_iter(["pid", "name"]):
                try:
                    if p.info["name"] and p.info["name"].lower() == target_clean.lower():
                        found_proc = p
                        break
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

        if not found_proc:
            return {"status": "FAILED", "error": f"Target process '{target_clean}' not found."}

        if found_proc.pid <= 4 or found_proc.pid == os.getpid() or found_proc.pid == os.getppid():
            return {"status": "BLOCKED", "error": f"PID {found_proc.pid} is a protected system or application process."}

        pname = found_proc.name()
        if pname.lower() in PROTECTED_PROCESS_ALLOWLIST:
            return {"status": "BLOCKED", "error": f"Process '{pname}' is protected in operating system allowlist."}

        found_proc.terminate()
        return {
            "status": "TERMINATED",
            "action": "TERMINATE_PROCESS",
            "execution_mode": "CONTROLLED_OPERATIONAL",
            "pid": found_proc.pid,
            "process_name": pname,
            "message": f"Process {pname} (PID: {found_proc.pid}) sent terminate signal after analyst approval.",
        }

    def _propose_network_block(self, remote_ip: str) -> Dict[str, Any]:
        """Generate a validated firewall block RECOMMENDATION (does not modify OS firewall)."""
        try:
            parsed = ipaddress.ip_address(remote_ip.strip())
        except ValueError:
            return {"status": "BLOCKED", "error": f"Invalid IP address: '{remote_ip}'."}

        if parsed.is_loopback or parsed.is_unspecified:
            return {"status": "BLOCKED", "error": f"Refusing to recommend blocking loopback/unspecified IP '{parsed}'."}

        return {
            "status": "RECOMMENDED",
            "action": "PROPOSE_NETWORK_BLOCK",
            "execution_mode": "RECOMMENDATION_ONLY",
            "is_operational": False,
            "target_ip": str(parsed),
            "message": (
                f"RECOMMENDATION ONLY: No firewall rule was applied automatically. "
                f"Analyst may apply an outbound block for {parsed} via approved firewall tooling."
            ),
        }

    def _propose_endpoint_isolation(self, hostname: str) -> Dict[str, Any]:
        """Generate an endpoint VLAN isolation RECOMMENDATION (does not modify network state)."""
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", hostname.strip()):
            return {"status": "BLOCKED", "error": f"Invalid hostname format: '{hostname}'."}

        return {
            "status": "RECOMMENDED",
            "action": "PROPOSE_ENDPOINT_ISOLATION",
            "execution_mode": "RECOMMENDATION_ONLY",
            "is_operational": False,
            "target_hostname": hostname.strip(),
            "message": (
                f"RECOMMENDATION ONLY: Host network isolation was NOT executed automatically. "
                f"Coordinate VLAN quarantine for '{hostname.strip()}' with network operations."
            ),
        }

    def _describe_expected_impact(self, action: str, target: str) -> str:
        if action == "QUARANTINE_FILE":
            return f"Will validate allowlisted path and move '{target}' to quarantine with SHA-256 verification (no deletion)."
        if action == "TERMINATE_PROCESS":
            return f"Will check system allowlist and send terminate signal to process '{target}'."
        if action == "PROPOSE_NETWORK_BLOCK":
            return f"RECOMMENDATION ONLY: Will validate IP '{target}' and emit a firewall block proposal (no OS changes)."
        if action == "PROPOSE_ENDPOINT_ISOLATION":
            return f"RECOMMENDATION ONLY: Will emit a VLAN isolation proposal for host '{target}' (no OS changes)."
        return "Simulated defensive action effect."
