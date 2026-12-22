import json
import os
from typing import List, Dict, Any, Optional

class AlertAnalyzer:
    def __init__(self, alerts_file: str = "alerts.json"):
        self.alerts_file = alerts_file
        self.alerts: List[Dict[str, Any]] = []
        
    def load_alerts(self) -> List[Dict[str, Any]]:
        """Safely loads alerts from the JSON file."""
        if not os.path.exists(self.alerts_file):
            print(f"Error: File {self.alerts_file} not found.")
            return []
            
        try:
            with open(self.alerts_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
                if not isinstance(data, list):
                    print("Error: JSON content is not a list of alerts.")
                    return []
                self.alerts = data
                return self.alerts
        except json.JSONDecodeError as e:
            print(f"Error decoding JSON from {self.alerts_file}: {e}")
            return []
        except Exception as e:
            print(f"Unexpected error reading {self.alerts_file}: {e}")
            return []

    def validate_alert(self, alert: Dict[str, Any]) -> bool:
        """Checks if the alert contains the minimum required fields."""
        if not isinstance(alert, dict):
            return False
            
        required_fields = ['alert_id', 'timestamp', 'event_type']
        for field in required_fields:
            if field not in alert or not alert[field]:
                return False
        return True

    def normalize_alert(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        """Normalizes the alert into a consistent structure."""
        normalized = {
            "alert_id": str(alert.get("alert_id", "UNKNOWN")),
            "timestamp": str(alert.get("timestamp", "")),
            "source_ip": str(alert.get("source_ip", "N/A")),
            "destination_ip": str(alert.get("destination_ip", "N/A")),
            "username": str(alert.get("username", "Unknown")),
            "event_type": str(alert.get("event_type", "Unknown Event")),
            "description": str(alert.get("description", "No description provided.")),
            "failed_attempts": int(alert.get("failed_attempts", 0)) if isinstance(alert.get("failed_attempts"), (int, str)) and str(alert.get("failed_attempts")).isdigit() else 0,
            "affected_asset": str(alert.get("affected_asset", "Unknown")),
            "source": str(alert.get("source", "Unknown")),
            "severity": str(alert.get("severity", "Info")).capitalize()
        }
        return normalized

    def get_alerts(self) -> List[Dict[str, Any]]:
        """Returns all valid, normalized alerts from the loaded file."""
        if not self.alerts:
            self.load_alerts()
            
        valid_normalized_alerts = []
        for alert in self.alerts:
            if self.validate_alert(alert):
                valid_normalized_alerts.append(self.normalize_alert(alert))
        return valid_normalized_alerts

    def get_alert_by_id(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Returns a specific valid, normalized alert by its ID, or None if not found."""
        for alert in self.get_alerts():
            if alert["alert_id"] == alert_id:
                return alert
        return None
