from pydantic import BaseModel
from typing import List, Optional, Dict, Any

class Alert(BaseModel):
    alert_id: str
    timestamp: str
    source_ip: str
    destination_ip: str
    username: str
    event_type: str
    description: str
    failed_attempts: int
    affected_asset: str
    source: str
    severity: str
    status: Optional[str] = "Open"

class Incident(BaseModel):
    incident_id: str
    alert_ids: List[str]
    title: str
    severity: str
    risk_score: int
    confidence: int
    attack_pattern: str
    summary: str
    key_evidence: List[str]
    recommended_priority: str
    status: Optional[str] = "Open"
