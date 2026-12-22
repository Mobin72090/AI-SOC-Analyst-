"""
Real Local Endpoint Telemetry Monitor for Defensive Security Operations.
Collects non-intrusive security-relevant events from the local operating system.
"""

import os
import sys
import time
import socket
import getpass
import platform
import subprocess
import hashlib
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Set
import psutil

from backend.config import FIM_WATCH_DIRECTORY, SENSITIVE_KEYWORDS


class EndpointMonitor:
    def __init__(self, fim_dir: Optional[str] = None):
        self.os_type = platform.system()  # 'Windows', 'Linux', 'Darwin'
        self.os_release = platform.release()
        self.hostname = socket.gethostname()
        self.username = getpass.getuser()
        self.is_admin = self._check_admin_privileges()

        # FIM Setup
        self.fim_dir = fim_dir or FIM_WATCH_DIRECTORY
        os.makedirs(self.fim_dir, exist_ok=True)
        self._fim_snapshot: Dict[str, float] = self._snapshot_fim_directory()

        # Process & Network Tracking State
        self._known_pids: Set[int] = set()
        self._known_connections: Set[str] = set()
        self._initial_scan_done = False

        # Status & Counters
        self.events_collected_count = 0
        self.last_poll_timestamp: Optional[str] = None
        self.monitoring_status = "ACTIVE"
        self._defender_cache: Optional[Dict[str, Any]] = None
        self._defender_cache_time: float = 0.0
        
    def _check_admin_privileges(self) -> bool:
        """Check if current Python process has administrative/root privileges."""
        try:
            if self.os_type == "Windows":
                import ctypes
                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            else:
                return os.geteuid() == 0
        except Exception:
            return False

    def _snapshot_fim_directory(self) -> Dict[str, float]:
        """Snapshot file path -> mtime mapping for File Integrity Monitoring."""
        snapshot = {}
        if not os.path.exists(self.fim_dir):
            return snapshot

        try:
            for root, _, files in os.walk(self.fim_dir):
                for f in files:
                    full_path = os.path.join(root, f)
                    try:
                        snapshot[full_path] = os.path.getmtime(full_path)
                    except OSError:
                        pass
        except Exception as e:
            print(f"[EndpointMonitor] Error snapshotting FIM directory: {e}")
        return snapshot

    def get_endpoint_status(self) -> Dict[str, Any]:
        """Method to return status summary of local endpoint monitor."""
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
            "defender_status": defender_info.get("status", "ACTIVE" if self.os_type == "Windows" else "N/A"),
            "defender_details": defender_info.get("details", "Windows Defender Active" if self.os_type == "Windows" else "Non-Windows Host"),
            "fim_watched_directory": self.fim_dir,
            "fim_files_count": len(self._fim_snapshot)
        }

    def get_defender_status(self) -> Dict[str, Any]:
        """Query Windows Defender status safely with a 60s cache to avoid blocking polls."""
        if self.os_type != "Windows":
            return {"status": "N/A", "details": f"Operating system is {self.os_type}"}

        now = time.time()
        if self._defender_cache is not None and (now - self._defender_cache_time) < 60.0:
            return self._defender_cache

        result = {"status": "ACTIVE", "details": "Windows Defender Service Running"}
        try:
            # Query MpComputerStatus via PowerShell
            cmd = "Get-MpComputerStatus | Select-Object -Property RealTimeProtectionEnabled, AntivirusEnabled, AMServiceEnabled | ConvertTo-Json"
            res = subprocess.run(["powershell", "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=3)
            if res.returncode == 0 and res.stdout.strip():
                import json
                data = json.loads(res.stdout)
                rt_enabled = data.get("RealTimeProtectionEnabled", True)
                av_enabled = data.get("AntivirusEnabled", True)
                if rt_enabled and av_enabled:
                    result = {"status": "ACTIVE", "details": "Windows Defender Real-Time Protection Enabled"}
                else:
                    result = {"status": "DEGRADED", "details": "Real-Time Protection or Antivirus disabled"}
        except Exception:
            pass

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
        evidence: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Normalize event strictly matching schema:
        {
            "event_id": "...",
            "timestamp": "...",
            "event_type": "...",
            "source": "REAL_ENDPOINT",
            "hostname": "...",
            "username": "...",
            "process_name": "...",
            "pid": null,
            "executable_path": "...",
            "source_ip": null,
            "destination_ip": null,
            "severity": "Low",
            "description": "...",
            "evidence": [],
            "is_real": true
        }
        """
        # Redact any accidental sensitive content in description or evidence
        clean_desc = self._redact_sensitive(description)
        clean_evidence = [self._redact_sensitive(ev) for ev in (evidence or [])]
        
        event_id = f"EVT-REAL-{int(time.time()*1000)%1000000:06d}-{pid or 0}"
        
        return {
            "event_id": event_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "source": "REAL_ENDPOINT",
            "hostname": self.hostname,
            "username": self.username,
            "process_name": process_name,
            "pid": pid,
            "executable_path": executable_path,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "severity": severity,
            "description": clean_desc,
            "evidence": clean_evidence,
            "is_real": True
        }

    def _redact_sensitive(self, text: str) -> str:
        if not text:
            return text
        lower = text.lower()
        for kw in SENSITIVE_KEYWORDS:
            if kw in lower and "=" in text:
                # Basic redaction of key=value pairs
                parts = text.split("=")
                if len(parts) > 1:
                    text = f"{parts[0]}=[REDACTED]"
        return text

    def poll_process_events(self) -> List[Dict[str, Any]]:
        """Poll for new process creations or noteworthy process metadata."""
        events = []
        current_pids = set()

        try:
            for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'create_time', 'username']):
                try:
                    pinfo = proc.info
                    pid = pinfo['pid']
                    current_pids.add(pid)

                    # Only emit events for newly spawned processes after initial scan
                    if self._initial_scan_done and pid not in self._known_pids:
                        name = pinfo['name'] or "unknown"
                        exe = pinfo['exe'] or ""
                        cmdline_list = pinfo.get('cmdline') or []
                        cmdline_str = " ".join(cmdline_list) if cmdline_list else exe

                        # Determine severity based on process characteristics
                        severity = "Low"
                        if "powershell" in name.lower() or "cmd.exe" in name.lower():
                            severity = "Medium"
                            if "-enc" in cmdline_str.lower() or "bypass" in cmdline_str.lower():
                                severity = "High"

                        evt = self.normalize_event(
                            event_type="PROCESS_SPAWN",
                            description=f"Process launched: {name} (PID: {pid})",
                            severity=severity,
                            process_name=name,
                            pid=pid,
                            executable_path=exe,
                            evidence=[
                                f"Command line: {cmdline_str[:200]}",
                                f"User context: {pinfo.get('username') or self.username}"
                            ]
                        )
                        events.append(evt)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue

            self._known_pids = current_pids
        except Exception as e:
            print(f"[EndpointMonitor] Process poll error: {e}")

        return events

    def poll_network_events(self) -> List[Dict[str, Any]]:
        """Poll active network socket connections for local endpoint."""
        events = []
        current_conns = set()

        try:
            conns = psutil.net_connections(kind='inet')
            for conn in conns:
                if conn.status == psutil.CONN_ESTABLISHED and conn.raddr:
                    conn_id = f"{conn.laddr.ip}:{conn.laddr.port}->{conn.raddr.ip}:{conn.raddr.port}"
                    current_conns.add(conn_id)

                    if self._initial_scan_done and conn_id not in self._known_connections:
                        # Extract process name if PID accessible
                        proc_name = None
                        exe_path = None
                        if conn.pid:
                            try:
                                p = psutil.Process(conn.pid)
                                proc_name = p.name()
                                exe_path = p.exe()
                            except Exception:
                                pass

                        evt = self.normalize_event(
                            event_type="NETWORK_CONNECTION",
                            description=f"Active outbound network connection established to {conn.raddr.ip}:{conn.raddr.port}",
                            severity="Low",
                            process_name=proc_name,
                            pid=conn.pid,
                            executable_path=exe_path,
                            source_ip=conn.laddr.ip,
                            destination_ip=conn.raddr.ip,
                            evidence=[
                                f"Local Socket: {conn.laddr.ip}:{conn.laddr.port}",
                                f"Remote Socket: {conn.raddr.ip}:{conn.raddr.port}",
                                f"Connection State: {conn.status}"
                            ]
                        )
                        events.append(evt)

            self._known_connections = current_conns
        except Exception as e:
            # Net connections might require elevation on some platforms
            pass

        return events

    def poll_fim_events(self) -> List[Dict[str, Any]]:
        """Poll configured directory for file modifications or additions."""
        events = []
        current_snapshot = self._snapshot_fim_directory()

        if self._initial_scan_done:
            # Check modified or new files
            for path, mtime in current_snapshot.items():
                fname = os.path.basename(path)
                if path not in self._fim_snapshot:
                    evt = self.normalize_event(
                        event_type="FILE_INTEGRITY_CHANGE",
                        description=f"New file created in monitored path: {fname}",
                        severity="Medium",
                        executable_path=path,
                        evidence=[f"Monitored File Path: {path}", "Change Type: FILE_CREATED"]
                    )
                    events.append(evt)
                elif mtime > self._fim_snapshot[path]:
                    evt = self.normalize_event(
                        event_type="FILE_INTEGRITY_CHANGE",
                        description=f"File modified in monitored path: {fname}",
                        severity="Low",
                        executable_path=path,
                        evidence=[f"Monitored File Path: {path}", "Change Type: FILE_MODIFIED"]
                    )
                    events.append(evt)

        self._fim_snapshot = current_snapshot
        return events

    def poll_auth_events(self) -> List[Dict[str, Any]]:
        """Poll Windows authentication events or local system auth events."""
        events = []
        if self.os_type != "Windows":
            return events

        # Query recent Security Log auth events (4624 success, 4625 failure) via PowerShell (last 1 min)
        try:
            ps_cmd = (
                "Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624,4625; StartTime=(Get-Date).AddMinutes(-1)} "
                "-ErrorAction SilentlyContinue | Select-Object -First 5 -Property Id, TimeCreated, Message | ConvertTo-Json"
            )
            res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=4)
            if res.returncode == 0 and res.stdout.strip():
                import json
                parsed = json.loads(res.stdout)
                items = parsed if isinstance(parsed, list) else [parsed]
                for item in items:
                    event_id_num = item.get("Id")
                    if event_id_num == 4625:
                        evt = self.normalize_event(
                            event_type="LOGIN_FAILURE",
                            description="Windows Failed Logon Attempt (Event ID 4625)",
                            severity="High",
                            evidence=["Event ID: 4625", f"Logon details: {str(item.get('Message', ''))[:150]}"]
                        )
                        events.append(evt)
                    elif event_id_num == 4624:
                        evt = self.normalize_event(
                            event_type="NORMAL_LOGIN",
                            description="Windows Successful Logon (Event ID 4624)",
                            severity="Low",
                            evidence=["Event ID: 4624"]
                        )
                        events.append(evt)
        except Exception:
            # Fallback gracefully if event log access is restricted or requires elevation
            pass

        return events

    def poll_telemetry(self) -> List[Dict[str, Any]]:
        """
        Main entrypoint: Poll all telemetry sources and return normalized events.
        """
        all_events = []
        
        # Collect telemetry components
        proc_evts = self.poll_process_events()
        net_evts = self.poll_network_events()
        fim_evts = self.poll_fim_events()
        auth_evts = self.poll_auth_events()

        all_events.extend(proc_evts)
        all_events.extend(net_evts)
        all_events.extend(fim_evts)
        all_events.extend(auth_evts)

        # On initial scan, complete setup without flooding history with pre-existing processes
        if not self._initial_scan_done:
            self._initial_scan_done = True
            # Generate a baseline telemetry status event
            baseline_evt = self.normalize_event(
                event_type="ENDPOINT_MONITOR_INITIALIZED",
                description=f"Real Local Endpoint Telemetry initialized on host {self.hostname} ({self.os_type}).",
                severity="Low",
                evidence=[
                    f"OS: {self.os_type} {self.os_release}",
                    f"User Context: {self.username} (Admin: {self.is_admin})",
                    f"Baseline Active Processes: {len(self._known_pids)}"
                ]
            )
            all_events.append(baseline_evt)

        self.events_collected_count += len(all_events)
        self.last_poll_timestamp = datetime.now(timezone.utc).isoformat()
        return all_events
