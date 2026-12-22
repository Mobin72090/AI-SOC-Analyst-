"""
Canonical Event Normalizer for AI SOC Analyst Platform.
Converts raw telemetry from endpoint monitors and simulation generators into normalized SecurityEvent dicts.
"""

import uuid
import time
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

class EventNormalizer:
    """Normalizes raw security telemetry into standardized SecurityEvent dictionary format."""
    
    @staticmethod
    def normalize(raw_event: Dict[str, Any], default_source: str = "REAL_ENDPOINT") -> Dict[str, Any]:
        now_iso = datetime.now(timezone.utc).isoformat()
        
        # Determine source & real/simulated flags
        source = raw_event.get("source", default_source)
        is_real = raw_event.get("is_real", source == "REAL_ENDPOINT")
        is_simulated = raw_event.get("is_simulated", not is_real)
        
        # Extract ID or generate canonical ID
        event_id = raw_event.get("event_id") or raw_event.get("alert_id") or raw_event.get("id")
        if not event_id:
            prefix = "EVT-REAL" if is_real else "EVT-SIM"
            event_id = f"{prefix}-{int(time.time()*1000)%1000000:06d}-{uuid.uuid4().hex[:4]}"
            
        # Parse timestamp
        timestamp = raw_event.get("timestamp") or now_iso
        
        # Extract fields with safe defaults & null fallback
        event_type = raw_event.get("event_type", "SECURITY_ANOMALY")
        severity = raw_event.get("severity", "Low")
        hostname = raw_event.get("hostname") or raw_event.get("affected_asset") or raw_event.get("asset") or "local-host"
        username = raw_event.get("username") or raw_event.get("user")
        
        source_ip = raw_event.get("source_ip")
        destination_ip = raw_event.get("destination_ip") or raw_event.get("dest_ip")
        source_port = raw_event.get("source_port")
        destination_port = raw_event.get("destination_port") or raw_event.get("dest_port")
        
        process_name = raw_event.get("process_name")
        process_id = raw_event.get("process_id") or raw_event.get("pid")
        file_path = raw_event.get("file_path") or raw_event.get("executable_path") or raw_event.get("exe")
        
        description = raw_event.get("description") or f"Security event {event_type} observed on {hostname}"
        evidence = raw_event.get("evidence") or []
        if isinstance(evidence, str):
            evidence = [evidence]
            
        normalized = {
            "id": event_id,
            "event_id": event_id,
            "timestamp": timestamp,
            "event_type": event_type,
            "source": source,
            "severity": severity,
            "hostname": hostname,
            "affected_asset": hostname,
            "asset": hostname,
            "username": username,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "process_name": process_name,
            "process_id": process_id,
            "file_path": file_path,
            "description": description,
            "evidence": evidence,
            "ingestion_time": now_iso,
            "is_real": is_real,
            "is_simulated": is_simulated
        }
        if "stage_name" in raw_event:
            normalized["stage_name"] = raw_event["stage_name"]
        return normalized
