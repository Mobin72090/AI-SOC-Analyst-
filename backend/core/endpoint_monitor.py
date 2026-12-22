"""
Real Local Endpoint Telemetry Monitor for Defensive Security Operations.
Collects non-intrusive security-relevant metadata from the local operating system.

Privacy boundary: Does NOT collect passwords, browser data, keystrokes,
private messages, screenshots, or personal document contents.
"""

import os
import json
import time
import socket
import getpass
import platform
import subprocess
import hashlib
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Set, Tuple
import psutil

from backend.config import FIM_WATCH_DIRECTORY
from backend.core.privacy import redact_text, redact_command_line

# Suspicious remote ports worth raising visibility on (not normal 80/443 traffic)
_NOTABLE_REMOTE_PORTS = {4444, 5555, 6667, 1337, 31337, 9001, 8081}
_MAX_SEEN_EVENT_KEYS = 500


def _compute_file_sha256(path: str) -> Optional[str]:
    """Compute SHA-256 digest of a file inside FIM_WATCH without storing contents."""
    try:
        sha256 = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(8192):
                sha256.update(chunk)
        return sha256.hexdigest()
    except OSError:
        return None


class EndpointMonitor:
    def __init__(self, fim_dir: Optional[str] = None):
        self.os_type = platform.system()  # 'Windows', 'Linux', 'Darwin'
        self.os_release = platform.release()
        self.hostname = socket.gethostname()
        self.username = getpass.getuser()
        self.is_admin = self._check_admin_privileges()

        # FIM Setup: path -> (mtime, sha256)
        self.fim_dir = fim_dir or FIM_WATCH_DIRECTORY
        os.makedirs(self.fim_dir, exist_ok=True)

        self.collector_status: Dict[str, Dict[str, str]] = {
            "process": {"status": "INITIALIZING", "detail": "Pending initial scan"},
            "network": {"status": "INITIALIZING", "detail": "Pending initial scan"},
            "fim": {"status": "INITIALIZING", "detail": f"Watching {self.fim_dir}"},
            "auth": {
                "status": "INITIALIZING" if self.os_type == "Windows" else "NOT_SUPPORTED",
                "detail": "Windows Security Log (4624/4625)" if self.os_type == "Windows" else f"OS is {self.os_type}",
            },
            "defender_status": {
                "status": "INITIALIZING" if self.os_type == "Windows" else "NOT_SUPPORTED",
                "detail": "Pending status check" if self.os_type == "Windows" else f"OS is {self.os_type}",
            },
            "defender_threats": {
                "status": "INITIALIZING" if self.os_type == "Windows" else "NOT_SUPPORTED",
                "detail": "Microsoft Defender Operational Log (1116/1117)" if self.os_type == "Windows" else f"OS is {self.os_type}",
            },
        }

        self._fim_snapshot: Dict[str, Tuple[float, Optional[str]]] = self._snapshot_fim_directory()

        # Process, Network & Windows Event Tracking State (prevents duplicate emission)
        self._known_pids: Set[int] = set()
        self._known_connections: Set[str] = set()
        self._seen_auth_events: Set[str] = set()
        self._seen_defender_events: Set[str] = set()
        self._initial_scan_done = False

        # Status & Counters
        self.events_collected_count = 0
        self.last_poll_timestamp: Optional[str] = None
        self.monitoring_status = "ACTIVE"
        self._defender_cache: Optional[Dict[str, Any]] = None
        self._defender_cache_time: float = 0.0

    def _set_collector_state(self, name: str, status: str, detail: str) -> None:
        self.collector_status[name] = {"status": status, "detail": redact_text(detail)[:200]}

    def _check_admin_privileges(self) -> bool:
        """Check if current Python process has administrative/root privileges."""
        try:
            if self.os_type == "Windows":
                import ctypes
                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            return os.geteuid() == 0
        except Exception:
            return False

    def _snapshot_fim_directory(self) -> Dict[str, Tuple[float, Optional[str]]]:
        """Snapshot file path -> (mtime, sha256) mapping for File Integrity Monitoring."""
        snapshot: Dict[str, Tuple[float, Optional[str]]] = {}
        if not os.path.exists(self.fim_dir):
            return snapshot

        try:
            for root, _, files in os.walk(self.fim_dir):
                for fname in files:
                    full_path = os.path.join(root, fname)
                    if os.path.islink(full_path):
                        continue
                    try:
                        mtime = os.path.getmtime(full_path)
                        file_hash = _compute_file_sha256(full_path)
                        snapshot[full_path] = (mtime, file_hash)
                    except OSError:
                        continue
            self._set_collector_state("fim", "ACTIVE", f"Watching {len(snapshot)} file(s) with SHA-256 baseline")
        except PermissionError:
            self._set_collector_state("fim", "LIMITED_PERMISSIONS", "Permission denied reading FIM directory")
        except Exception as e:
            self._set_collector_state("fim", "ERROR", f"FIM snapshot error: {type(e).__name__}")
        return snapshot

    def get_endpoint_status(self) -> Dict[str, Any]:
        """Return status summary of local endpoint monitor."""
        return self.get_status()

    def get_status(self) -> Dict[str, Any]:
        """Return public status summary of the local endpoint monitor."""
        defender_info = self.get_defender_status()
        return {
            "hostname": self.hostname,
            "os_type": self.os_type,
            "os_release": self.os_release,
            "username": self.username,
            "is_admin": self.is_admin,
            "monitoring_status": self.monitoring_status,
            "last_telemetry": self.last_poll_timestamp or datetime.now(timezone.utc).isoformat(),
            "events_collected": self.events_collected_count,
            "defender_status": defender_info.get("status", "UNKNOWN"),
            "defender_details": defender_info.get("details", "Defender status unavailable"),
            "fim_watched_directory": self.fim_dir,
            "fim_files_count": len(self._fim_snapshot),
            "collector_status": self.collector_status,
        }

    def get_defender_status(self) -> Dict[str, Any]:
        """Query Windows Defender status safely with a 60s cache to avoid blocking polls."""
        if self.os_type != "Windows":
            self._set_collector_state("defender_status", "NOT_SUPPORTED", f"Operating system is {self.os_type}")
            return {"status": "N/A", "details": f"Operating system is {self.os_type}"}

        now = time.time()
        if self._defender_cache is not None and (now - self._defender_cache_time) < 60.0:
            return self._defender_cache

        result = {"status": "UNKNOWN", "details": "Defender status unavailable (PowerShell query did not return data)"}
        try:
            cmd = (
                "Get-MpComputerStatus -ErrorAction Stop | "
                "Select-Object -Property RealTimeProtectionEnabled, AntivirusEnabled, AMServiceEnabled | "
                "ConvertTo-Json"
            )
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", cmd],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if res.returncode == 0 and res.stdout.strip():
                data = json.loads(res.stdout)
                rt_enabled = data.get("RealTimeProtectionEnabled")
                av_enabled = data.get("AntivirusEnabled")
                if rt_enabled and av_enabled:
                    result = {"status": "ACTIVE", "details": "Windows Defender Real-Time Protection Enabled"}
                    self._set_collector_state("defender_status", "ACTIVE", result["details"])
                else:
                    result = {"status": "DEGRADED", "details": "Real-Time Protection or Antivirus disabled"}
                    self._set_collector_state("defender_status", "DEGRADED", result["details"])
            elif "access" in (res.stderr or "").lower() or "denied" in (res.stderr or "").lower():
                result = {"status": "LIMITED_PERMISSIONS", "details": "Insufficient permissions to query Defender status"}
                self._set_collector_state("defender_status", "LIMITED_PERMISSIONS", result["details"])
            else:
                self._set_collector_state("defender_status", "UNAVAILABLE", "Get-MpComputerStatus returned no status")
        except subprocess.TimeoutExpired:
            result = {"status": "UNAVAILABLE", "details": "Defender status query timed out"}
            self._set_collector_state("defender_status", "UNAVAILABLE", result["details"])
        except FileNotFoundError:
            result = {"status": "UNAVAILABLE", "details": "PowerShell executable not available"}
            self._set_collector_state("defender_status", "UNAVAILABLE", result["details"])
        except Exception as e:
            result = {"status": "UNAVAILABLE", "details": f"Defender status query error: {type(e).__name__}"}
            self._set_collector_state("defender_status", "ERROR", result["details"])

        self._defender_cache = result
        self._defender_cache_time = now
        return result

    def normalize_event(
        self,
        event_type: str,
        description: str,
        severity: str = "Low",
        process_name: Optional[str] = None,
        pid: Optional[int] = None,
        executable_path: Optional[str] = None,
        source_ip: Optional[str] = None,
        destination_ip: Optional[str] = None,
        destination_port: Optional[int] = None,
        source_port: Optional[int] = None,
        command_line: Optional[str] = None,
        evidence: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Normalize real endpoint event with strict sensitive-data redaction."""
        clean_desc = redact_text(description)
        clean_evidence = [redact_text(ev) for ev in (evidence or [])]
        clean_cmdline = redact_command_line(command_line) if command_line else None

        event_id = f"EVT-REAL-{int(time.time() * 1000) % 1000000:06d}-{pid or 0}"

        evt: Dict[str, Any] = {
            "event_id": event_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "source": "REAL_ENDPOINT",
            "hostname": self.hostname,
            "username": self.username,
            "process_name": process_name,
            "pid": pid,
            "process_id": pid,
            "executable_path": executable_path,
            "file_path": executable_path,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "severity": severity,
            "description": clean_desc,
            "evidence": clean_evidence,
            "is_real": True,
            "is_simulated": False,
        }
        if clean_cmdline:
            evt["command_line"] = clean_cmdline
        return evt

    def _redact_sensitive(self, text: str) -> str:
        """Backwards-compatible wrapper around centralized privacy.redact_text."""
        return redact_text(text)

    def _remember_key(self, cache: Set[str], key: str) -> bool:
        """Return True if key is new and add it, bounding memory."""
        if key in cache:
            return False
        if len(cache) >= _MAX_SEEN_EVENT_KEYS:
            cache.clear()
        cache.add(key)
        return True

    def poll_process_events(self) -> List[Dict[str, Any]]:
        """Poll for new process creations with command-line credential redaction."""
        events: List[Dict[str, Any]] = []
        current_pids: Set[int] = set()
        accessible = 0

        try:
            for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "username"]):
                try:
                    pinfo = proc.info
                    pid = pinfo["pid"]
                    current_pids.add(pid)
                    accessible += 1

                    # Only emit events for newly spawned processes after initial baseline scan
                    if self._initial_scan_done and pid not in self._known_pids:
                        name = pinfo["name"] or "unknown"
                        exe = pinfo["exe"] or ""
                        cmdline_list = pinfo.get("cmdline") or []
                        raw_cmdline = " ".join(cmdline_list) if cmdline_list else exe
                        safe_cmdline = redact_command_line(raw_cmdline)
                        cmd_lower = raw_cmdline.lower()
                        name_lower = name.lower()

                        event_type = "PROCESS_SPAWN"
                        severity = "Low"

                        if "powershell" in name_lower or "pwsh" in name_lower:
                            if any(flag in cmd_lower for flag in ["-enc", "-encodedcommand", "bypass", "downloadstring", "frombase64string"]):
                                event_type = "POWERSHELL_ACTIVITY"
                                severity = "High"
                            else:
                                severity = "Medium"
                        elif "cmd.exe" in name_lower:
                            severity = "Medium"
                            if "/c " in cmd_lower and any(tok in cmd_lower for tok in ["certutil", "bitsadmin", "mshta", "regsvr32"]):
                                severity = "High"

                        evt = self.normalize_event(
                            event_type=event_type,
                            description=f"Process launched: {name} (PID: {pid})",
                            severity=severity,
                            process_name=name,
                            pid=pid,
                            executable_path=exe,
                            command_line=safe_cmdline,
                            evidence=[
                                f"Command line: {safe_cmdline}",
                                f"User context: {pinfo.get('username') or self.username}",
                            ],
                        )
                        events.append(evt)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue

            self._known_pids = current_pids
            self._set_collector_state("process", "ACTIVE", f"Tracking {accessible} accessible process(es)")
        except psutil.AccessDenied:
            self._set_collector_state("process", "LIMITED_PERMISSIONS", "Access denied enumerating processes")
        except Exception as e:
            self._set_collector_state("process", "ERROR", f"Process poll error: {type(e).__name__}")

        return events

    def poll_network_events(self) -> List[Dict[str, Any]]:
        """Poll active outbound network socket metadata for local endpoint."""
        events: List[Dict[str, Any]] = []
        current_conns: Set[str] = set()

        try:
            conns = psutil.net_connections(kind="inet")
            for conn in conns:
                if conn.status == psutil.CONN_ESTABLISHED and conn.raddr:
                    conn_id = f"{conn.laddr.ip}:{conn.laddr.port}->{conn.raddr.ip}:{conn.raddr.port}"
                    current_conns.add(conn_id)

                    if self._initial_scan_done and conn_id not in self._known_connections:
                        proc_name = None
                        exe_path = None
                        if conn.pid:
                            try:
                                p = psutil.Process(conn.pid)
                                proc_name = p.name()
                                exe_path = p.exe()
                            except (psutil.NoSuchProcess, psutil.AccessDenied):
                                pass

                        severity = "Medium" if conn.raddr.port in _NOTABLE_REMOTE_PORTS else "Low"
                        evt = self.normalize_event(
                            event_type="NETWORK_CONNECTION",
                            description=f"Active outbound network connection to {conn.raddr.ip}:{conn.raddr.port}",
                            severity=severity,
                            process_name=proc_name,
                            pid=conn.pid,
                            executable_path=exe_path,
                            source_ip=conn.laddr.ip,
                            source_port=conn.laddr.port,
                            destination_ip=conn.raddr.ip,
                            destination_port=conn.raddr.port,
                            evidence=[
                                f"Local Socket: {conn.laddr.ip}:{conn.laddr.port}",
                                f"Remote Socket: {conn.raddr.ip}:{conn.raddr.port}",
                                f"Connection State: {conn.status}",
                            ],
                        )
                        events.append(evt)

            self._known_connections = current_conns
            self._set_collector_state("network", "ACTIVE", f"Tracking {len(current_conns)} established socket(s)")
        except psutil.AccessDenied:
            self._set_collector_state("network", "LIMITED_PERMISSIONS", "Elevation required for socket telemetry")
        except Exception as e:
            self._set_collector_state("network", "UNAVAILABLE", f"Socket telemetry unavailable: {type(e).__name__}")

        return events

    def poll_fim_events(self) -> List[Dict[str, Any]]:
        """Poll FIM_WATCH directory for creations, modifications (SHA-256), and deletions."""
        events: List[Dict[str, Any]] = []
        current_snapshot = self._snapshot_fim_directory()

        if self._initial_scan_done:
            # Created or modified files
            for path, (mtime, file_hash) in current_snapshot.items():
                fname = os.path.basename(path)
                if path not in self._fim_snapshot:
                    evt = self.normalize_event(
                        event_type="FILE_INTEGRITY_CHANGE",
                        description=f"New file created in monitored path: {fname}",
                        severity="Medium",
                        executable_path=path,
                        evidence=[
                            f"Monitored File Path: {path}",
                            "Change Type: FILE_CREATED",
                            f"SHA-256: {file_hash or 'UNAVAILABLE'}",
                        ],
                    )
                    events.append(evt)
                else:
                    old_mtime, old_hash = self._fim_snapshot[path]
                    hash_changed = file_hash is not None and old_hash is not None and file_hash != old_hash
                    if hash_changed or (mtime > old_mtime and file_hash != old_hash):
                        evt = self.normalize_event(
                            event_type="FILE_INTEGRITY_CHANGE",
                            description=f"File content modified in monitored path: {fname}",
                            severity="Medium",
                            executable_path=path,
                            evidence=[
                                f"Monitored File Path: {path}",
                                "Change Type: FILE_MODIFIED",
                                f"Previous SHA-256: {old_hash or 'UNAVAILABLE'}",
                                f"Current SHA-256: {file_hash or 'UNAVAILABLE'}",
                            ],
                        )
                        events.append(evt)

            # Deleted files
            for path in set(self._fim_snapshot.keys()) - set(current_snapshot.keys()):
                fname = os.path.basename(path)
                evt = self.normalize_event(
                    event_type="FILE_INTEGRITY_CHANGE",
                    description=f"File removed from monitored path: {fname}",
                    severity="Medium",
                    executable_path=path,
                    evidence=[
                        f"Monitored File Path: {path}",
                        "Change Type: FILE_DELETED",
                    ],
                )
                events.append(evt)

        self._fim_snapshot = current_snapshot
        return events

    def poll_auth_events(self) -> List[Dict[str, Any]]:
        """Poll Windows Security Log authentication events (4624/4625) with deduplication."""
        events: List[Dict[str, Any]] = []
        if self.os_type != "Windows":
            return events

        try:
            ps_cmd = (
                "Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624,4625; StartTime=(Get-Date).AddMinutes(-2)} "
                "-ErrorAction Stop | Select-Object -First 10 -Property RecordId, Id, TimeCreated, Message | ConvertTo-Json"
            )
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if res.returncode == 0 and res.stdout.strip():
                parsed = json.loads(res.stdout)
                items = parsed if isinstance(parsed, list) else [parsed]
                for item in items:
                    event_id_num = item.get("Id")
                    dedup_key = f"{item.get('RecordId')}-{event_id_num}-{item.get('TimeCreated')}"
                    if not self._remember_key(self._seen_auth_events, dedup_key):
                        continue

                    if event_id_num == 4625:
                        evt = self.normalize_event(
                            event_type="LOGIN_FAILURE",
                            description="Windows Failed Logon Attempt (Event ID 4625)",
                            severity="High",
                            evidence=[
                                "Event ID: 4625",
                                f"Record ID: {item.get('RecordId')}",
                                f"Logon details: {redact_text(str(item.get('Message', '')))[:150]}",
                            ],
                        )
                        events.append(evt)
                    elif event_id_num == 4624:
                        evt = self.normalize_event(
                            event_type="NORMAL_LOGIN",
                            description="Windows Successful Logon (Event ID 4624)",
                            severity="Low",
                            evidence=[
                                "Event ID: 4624",
                                f"Record ID: {item.get('RecordId')}",
                            ],
                        )
                        events.append(evt)
                self._set_collector_state("auth", "ACTIVE", "Reading Windows Security Log (4624/4625)")
            else:
                stderr_lower = (res.stderr or "").lower()
                if "unauthorized" in stderr_lower or "access" in stderr_lower or "denied" in stderr_lower:
                    self._set_collector_state("auth", "LIMITED_PERMISSIONS", "Run as Administrator to read Security Event Log")
                elif "no events were found" in stderr_lower:
                    self._set_collector_state("auth", "ACTIVE", "No recent logon events in last 2 minutes")
                else:
                    self._set_collector_state("auth", "UNAVAILABLE", "Security Event Log unavailable in current context")
        except subprocess.TimeoutExpired:
            self._set_collector_state("auth", "UNAVAILABLE", "Security Event Log query timed out")
        except Exception as e:
            self._set_collector_state("auth", "UNAVAILABLE", f"Auth collector error: {type(e).__name__}")

        return events

    def poll_defender_threat_events(self) -> List[Dict[str, Any]]:
        """Poll Microsoft Defender Operational Log (Event IDs 1116/1117) with deduplication."""
        events: List[Dict[str, Any]] = []
        if self.os_type != "Windows":
            return events

        try:
            ps_cmd = (
                "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; "
                "ID=1116,1117; StartTime=(Get-Date).AddMinutes(-10)} -ErrorAction Stop | "
                "Select-Object -First 10 -Property RecordId, Id, TimeCreated, Message | ConvertTo-Json"
            )
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=4,
            )
            if res.returncode == 0 and res.stdout.strip():
                parsed = json.loads(res.stdout)
                items = parsed if isinstance(parsed, list) else [parsed]
                for item in items:
                    event_id_num = item.get("Id")
                    dedup_key = f"DEF-{item.get('RecordId')}-{event_id_num}"
                    if not self._remember_key(self._seen_defender_events, dedup_key):
                        continue

                    action_note = "threat detected" if event_id_num == 1116 else "threat action taken"
                    evt = self.normalize_event(
                        event_type="MALWARE_DETECTED",
                        description=f"Microsoft Defender {action_note} (Event ID {event_id_num})",
                        severity="Critical",
                        evidence=[
                            f"Defender Event ID: {event_id_num}",
                            f"Record ID: {item.get('RecordId')}",
                            f"Details: {redact_text(str(item.get('Message', '')))[:200]}",
                        ],
                    )
                    events.append(evt)
                self._set_collector_state("defender_threats", "ACTIVE", "Monitoring Defender Operational Log (1116/1117)")
            else:
                stderr_lower = (res.stderr or "").lower()
                if "no events were found" in stderr_lower:
                    self._set_collector_state("defender_threats", "ACTIVE", "No recent Defender threat events")
                elif "access" in stderr_lower or "denied" in stderr_lower:
                    self._set_collector_state("defender_threats", "LIMITED_PERMISSIONS", "Insufficient permissions for Defender event log")
                else:
                    self._set_collector_state("defender_threats", "UNAVAILABLE", "Defender Operational Log unavailable")
        except subprocess.TimeoutExpired:
            self._set_collector_state("defender_threats", "UNAVAILABLE", "Defender event query timed out")
        except Exception as e:
            self._set_collector_state("defender_threats", "UNAVAILABLE", f"Defender collector error: {type(e).__name__}")

        return events

    def poll_telemetry(self) -> List[Dict[str, Any]]:
        """Main entrypoint: Poll all telemetry sources and return redacted normalized events."""
        if self.monitoring_status != "ACTIVE":
            return []

        all_events: List[Dict[str, Any]] = []
        all_events.extend(self.poll_process_events())
        all_events.extend(self.poll_network_events())
        all_events.extend(self.poll_fim_events())
        all_events.extend(self.poll_auth_events())
        all_events.extend(self.poll_defender_threat_events())

        if not self._initial_scan_done:
            self._initial_scan_done = True
            baseline_evt = self.normalize_event(
                event_type="ENDPOINT_MONITOR_INITIALIZED",
                description=f"Real Local Endpoint Telemetry initialized on host {self.hostname} ({self.os_type}).",
                severity="Low",
                evidence=[
                    f"OS: {self.os_type} {self.os_release}",
                    f"User Context: {self.username} (Admin: {self.is_admin})",
                    f"Baseline Active Processes: {len(self._known_pids)}",
                    f"FIM Files Baselined: {len(self._fim_snapshot)}",
                ],
            )
            all_events.append(baseline_evt)

        self.events_collected_count += len(all_events)
        self.last_poll_timestamp = datetime.now(timezone.utc).isoformat()
        return all_events
