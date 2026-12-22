import random
import time
from datetime import datetime
from typing import Dict, Any, List, Optional

class LiveEventGenerator:
    """
    Real-Time Security Event Generator for AI SOC Analyst Demonstration.
    Produces clearly labelled SIMULATED LIVE TELEMETRY security events.
    """
    
    EVENT_TYPES = [
        "NORMAL_LOGIN",
        "LOGIN_FAILURE",
        "BRUTE_FORCE",
        "SUSPICIOUS_LOGIN",
        "PORT_SCAN",
        "POWERSHELL_ACTIVITY",
        "MALWARE_DETECTED",
        "PRIVILEGED_ACTIVITY",
        "CREDENTIAL_COMPROMISE",
        "UNUSUAL_FILE_ACCESS"
    ]
    
    ATTACK_SCENARIO_STAGES = [
        {
            "stage_name": "RECONNAISSANCE",
            "event_type": "PORT_SCAN",
            "severity": "Medium",
            "asset": "dmz-subnet-gateway",
            "source_ip": "198.51.100.99",
            "destination": "10.0.0.0/24",
            "username": "anonymous",
            "description": "SIMULATED LIVE TELEMETRY: Sequential port scan detected across DMZ subnet range 10.0.0.1-254 from external IP 198.51.100.99."
        },
        {
            "stage_name": "INITIAL ACCESS",
            "event_type": "SUSPICIOUS_LOGIN",
            "severity": "High",
            "asset": "corp-vpn-gw",
            "source_ip": "198.51.100.99",
            "destination": "10.0.0.1",
            "username": "asmith",
            "description": "SIMULATED LIVE TELEMETRY: Successful VPN authentication for user 'asmith' from anomalous geographic location (198.51.100.99)."
        },
        {
            "stage_name": "CREDENTIAL ACCESS",
            "event_type": "CREDENTIAL_COMPROMISE",
            "severity": "Critical",
            "asset": "sso-portal",
            "source_ip": "198.51.100.99",
            "destination": "10.0.0.15",
            "username": "asmith",
            "description": "SIMULATED LIVE TELEMETRY: Credential spraying detected. SSO token harvested and reused across 5 internal service endpoints."
        },
        {
            "stage_name": "EXECUTION",
            "event_type": "POWERSHELL_ACTIVITY",
            "severity": "High",
            "asset": "workstation-asmith",
            "source_ip": "10.0.0.45",
            "destination": "10.0.0.45",
            "username": "asmith",
            "description": "SIMULATED LIVE TELEMETRY: Encoded PowerShell payload execution with '-ExecutionPolicy Bypass -NoProfile' flags on workstation-asmith."
        },
        {
            "stage_name": "MALWARE DETECTION",
            "event_type": "MALWARE_DETECTED",
            "severity": "Critical",
            "asset": "workstation-asmith",
            "source_ip": "198.51.100.99",
            "destination": "10.0.0.45",
            "username": "asmith",
            "description": "SIMULATED LIVE TELEMETRY: Antivirus heuristic trigger detected Ransomware.Loader payload drop on workstation-asmith."
        },
        {
            "stage_name": "PRIVILEGE ESCALATION",
            "event_type": "PRIVILEGED_ACTIVITY",
            "severity": "Critical",
            "asset": "domain-controller",
            "source_ip": "10.0.0.45",
            "destination": "10.0.0.2",
            "username": "sysadmin",
            "description": "SIMULATED LIVE TELEMETRY: Unauthorized Active Directory group membership modification. Account 'sysadmin' added to Domain Admins."
        },
        {
            "stage_name": "POSSIBLE COMPROMISE",
            "event_type": "UNUSUAL_FILE_ACCESS",
            "severity": "High",
            "asset": "file-server-finance",
            "source_ip": "10.0.0.45",
            "destination": "10.0.0.80",
            "username": "sysadmin",
            "description": "SIMULATED LIVE TELEMETRY: Mass file access anomaly detected. Over 450 confidential financial records downloaded within 60 seconds."
        }
    ]
    
    def __init__(self):
        self.counter = 1010
        self.current_scenario_step = 0
        self.scenario_active = False

    def generate_id(self) -> str:
        self.counter += 1
        return f"SIM-ALT-{self.counter}"

    def generate_scenario_event(self) -> Dict[str, Any]:
        """Returns the next event in the predefined attack scenario."""
        if self.current_scenario_step >= len(self.ATTACK_SCENARIO_STAGES):
            self.current_scenario_step = 0
            
        stage = self.ATTACK_SCENARIO_STAGES[self.current_scenario_step]
        event_id = self.generate_id()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        event = {
            "event_id": event_id,
            "alert_id": event_id,  # compatibility with alert models
            "timestamp": now_str,
            "event_type": stage["event_type"],
            "severity": stage["severity"],
            "source_ip": stage["source_ip"],
            "destination": stage["destination"],
            "username": stage["username"],
            "affected_asset": stage["asset"],
            "asset": stage["asset"],
            "description": stage["description"],
            "stage_name": stage["stage_name"],
            "step": self.current_scenario_step + 1,
            "total_steps": len(self.ATTACK_SCENARIO_STAGES),
            "is_simulated": True,
            "simulated_label": "SIMULATED LIVE TELEMETRY"
        }
        
        self.current_scenario_step += 1
        return event

    def generate_random_event(self) -> Dict[str, Any]:
        """Generates a random simulated background event."""
        event_type = random.choice(self.EVENT_TYPES)
        event_id = self.generate_id()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        user_list = ["asmith", "bwilson", "jdoe", "sysadmin", "dev_user"]
        asset_list = ["workstation-asmith", "workstation-bwilson", "app-server-01", "corp-vpn-gw", "file-server-finance"]
        ip_list = ["198.51.100.99", "192.168.1.105", "10.0.0.45", "203.0.113.42", "172.16.0.12"]
        
        severity_map = {
            "NORMAL_LOGIN": "Low",
            "LOGIN_FAILURE": "Low",
            "BRUTE_FORCE": "High",
            "SUSPICIOUS_LOGIN": "High",
            "PORT_SCAN": "Medium",
            "POWERSHELL_ACTIVITY": "High",
            "MALWARE_DETECTED": "Critical",
            "PRIVILEGED_ACTIVITY": "Critical",
            "CREDENTIAL_COMPROMISE": "Critical",
            "UNUSUAL_FILE_ACCESS": "Medium"
        }
        
        sev = severity_map.get(event_type, "Low")
        user = random.choice(user_list)
        asset = random.choice(asset_list)
        ip = random.choice(ip_list)
        
        return {
            "event_id": event_id,
            "alert_id": event_id,
            "timestamp": now_str,
            "event_type": event_type,
            "severity": sev,
            "source_ip": ip,
            "destination": f"10.0.0.{random.randint(2, 200)}",
            "username": user,
            "affected_asset": asset,
            "asset": asset,
            "description": f"SIMULATED LIVE TELEMETRY: Activity of type {event_type} observed on {asset} by user {user}.",
            "stage_name": "LIVE STREAM",
            "is_simulated": True,
            "simulated_label": "SIMULATED LIVE TELEMETRY"
        }

    def reset(self):
        self.current_scenario_step = 0
        self.counter = 1010
