"""
Gemini AI Incident Investigator.
Enforces strict input redaction, minimal security context, structured output validation,
safe error handling, and clear separation between verified evidence and AI interpretation.
"""

import os
import json
import time
from typing import List, Dict, Any, Optional
from google import genai
from google.genai import types
from dotenv import load_dotenv

from backend.core.privacy import redact_event, redact_text


def _validate_investigation(raw: Any, fallback_id: str) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    required = [
        "incident_id", "attack_summary", "attack_stage", "timeline",
        "attack_progression", "affected_assets", "affected_users",
        "mitre_attack", "risk_explanation", "key_findings",
        "next_investigation_steps",
    ]
    if any(field not in raw for field in required):
        return None

    timeline = []
    if isinstance(raw.get("timeline"), list):
        for item in raw["timeline"][:20]:
            if isinstance(item, dict):
                timeline.append({
                    "timestamp": redact_text(str(item.get("timestamp", "")))[:60],
                    "alert_id": redact_text(str(item.get("alert_id", "")))[:40],
                    "event": redact_text(str(item.get("event", "")))[:120],
                    "significance": redact_text(str(item.get("significance", "")))[:240],
                })

    mitre = []
    if isinstance(raw.get("mitre_attack"), list):
        for m in raw["mitre_attack"][:12]:
            if isinstance(m, dict):
                mitre.append({
                    "technique_id": redact_text(str(m.get("technique_id", "")))[:20],
                    "technique_name": redact_text(str(m.get("technique_name", "")))[:100],
                    "reason": redact_text(str(m.get("reason", "")))[:240],
                })

    def _str_list(val: Any, limit: int = 12) -> List[str]:
        if not isinstance(val, list):
            return []
        return [redact_text(str(x))[:300] for x in val[:limit] if str(x).strip()]

    return {
        "incident_id": redact_text(str(raw.get("incident_id") or fallback_id))[:40],
        "attack_summary": redact_text(str(raw.get("attack_summary") or ""))[:1000],
        "attack_stage": redact_text(str(raw.get("attack_stage") or "Unknown"))[:100],
        "timeline": timeline,
        "attack_progression": _str_list(raw.get("attack_progression")),
        "affected_assets": _str_list(raw.get("affected_assets")),
        "affected_users": _str_list(raw.get("affected_users")),
        "mitre_attack": mitre,
        "risk_explanation": redact_text(str(raw.get("risk_explanation") or ""))[:600],
        "key_findings": _str_list(raw.get("key_findings")),
        "next_investigation_steps": _str_list(raw.get("next_investigation_steps")),
        "ai_generated": True,
        "execution_allowed": False,
        "verification_note": "AI-generated investigation. Confirm all findings against raw logs before taking action.",
    }


class IncidentInvestigator:
    def __init__(self):
        load_dotenv()
        self.api_key = os.environ.get("GEMINI_API_KEY")
        if not self.api_key or self.api_key == "your_api_key_here":
            self.configured = False
            self.client = None
            print("Warning: GEMINI_API_KEY is not configured or is set to default.")
        else:
            self.configured = True
            self.client = genai.Client(
                api_key=self.api_key,
                http_options=types.HttpOptions(timeout=15000),
            )

    def investigate_incident(self, incident: Dict[str, Any], alerts: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Reconstruct a likely attack story from redacted incident and alert metadata."""
        if not self.configured or not self.client:
            return None
        if not incident or not alerts:
            return None

        safe_incident = redact_event({
            k: incident[k]
            for k in ("incident_id", "title", "severity", "risk_score", "confidence",
                      "attack_pattern", "summary", "key_evidence", "affected_assets", "alert_ids")
            if k in incident and incident[k] is not None
        })
        safe_alerts = [
            redact_event({
                k: a[k]
                for k in ("alert_id", "event_id", "timestamp", "event_type", "severity",
                          "source", "source_ip", "destination_ip", "username",
                          "affected_asset", "hostname", "process_name", "description", "evidence")
                if k in a and a[k] is not None
            })
            for a in alerts[:20]
        ]
        fallback_id = str(incident.get("incident_id", "UNKNOWN"))

        prompt = f"""
You are an expert AI SOC Analyst. Investigate this correlated incident and reconstruct the likely attack story from the supplied alerts only.

Rules:
- Do NOT invent evidence that is not present in the supplied alerts.
- Explicitly state when something cannot be determined or requires verification.
- Distinguish confirmed evidence from AI interpretation.
- Never instruct automatic destructive execution or arbitrary commands.

Incident Data (redacted):
{json.dumps(safe_incident, indent=2)}

Associated Alerts Data (redacted):
{json.dumps(safe_alerts, indent=2)}

Return strictly a JSON object:
{{
  "incident_id": "{fallback_id}",
  "attack_summary": "<short summary>",
  "attack_stage": "<e.g., Initial Access, Execution, Persistence, Exfiltration>",
  "timeline": [
    {{
      "timestamp": "<timestamp>",
      "alert_id": "<alert ID>",
      "event": "<event name>",
      "significance": "<why this matters>"
    }}
  ],
  "attack_progression": ["<Step 1>", "<Step 2>"],
  "affected_assets": ["<asset 1>"],
  "affected_users": ["<user 1>"],
  "mitre_attack": [
    {{
      "technique_id": "<e.g., T1078>",
      "technique_name": "<name>",
      "reason": "<why this applies>"
    }}
  ],
  "risk_explanation": "<why this incident received its risk score>",
  "key_findings": ["<Finding 1>"],
  "next_investigation_steps": ["<Step 1>"]
}}
"""
        model_name = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
        fallback_model = os.getenv("GEMINI_FALLBACK_MODEL", "gemini-flash-lite-latest")
        retry_delays = [1, 2]

        for attempt in range(len(retry_delays) + 1):
            try:
                response = self.client.models.generate_content(
                    model=model_name,
                    contents=prompt,
                    config=types.GenerateContentConfig(response_mime_type="application/json"),
                )
                return _validate_investigation(json.loads(response.text), fallback_id)
            except json.JSONDecodeError as e:
                print(f"Error: Failed to parse AI investigation JSON: {e}")
                return None
            except Exception as e:
                error_str = str(e)
                if any(code in error_str for code in ("503", "UNAVAILABLE", "429", "RESOURCE_EXHAUSTED")):
                    if attempt < len(retry_delays):
                        time.sleep(retry_delays[attempt])
                    else:
                        try:
                            response = self.client.models.generate_content(
                                model=fallback_model,
                                contents=prompt,
                                config=types.GenerateContentConfig(response_mime_type="application/json"),
                            )
                            return _validate_investigation(json.loads(response.text), fallback_id)
                        except Exception as fallback_e:
                            print(f"Error calling Gemini investigation fallback: {fallback_e}")
                            return None
                else:
                    print(f"Error calling Gemini investigation API: {type(e).__name__}")
                    return None
