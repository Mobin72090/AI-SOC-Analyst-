"""
Gemini AI Alert Triage Analyzer.
Enforces backend-only API key handling, strict input redaction, minimal security context,
structured output validation, safe error handling, and explicit AI-vs-evidence separation.
"""

import os
import json
import time
from typing import Dict, Any, Optional
from google import genai
from google.genai import types
from dotenv import load_dotenv

from backend.core.privacy import redact_event, redact_text

_ALLOWED_ALERT_FIELDS = (
    "alert_id", "event_id", "timestamp", "event_type", "severity",
    "source", "source_ip", "destination_ip", "source_port", "destination_port",
    "username", "affected_asset", "hostname", "process_name", "process_id",
    "failed_attempts", "description", "evidence", "command_line",
)
_VALID_CLASSIFICATIONS = {"Benign", "Suspicious"}
_VALID_SEVERITIES = {"Low", "Medium", "High", "Critical"}


def _clamp_int(value: Any, default: int = 50, low: int = 0, high: int = 100) -> int:
    try:
        return max(low, min(high, int(round(float(value)))))
    except (TypeError, ValueError):
        return default


def _sanitize_str_list(value: Any, max_items: int = 8, max_len: int = 300) -> list:
    if not isinstance(value, list):
        return []
    out = []
    for item in value[:max_items]:
        if isinstance(item, str) and item.strip():
            out.append(redact_text(item.strip())[:max_len])
    return out


def validate_analysis_output(raw: Any) -> Optional[Dict[str, Any]]:
    """Strictly validate and normalize Gemini alert triage JSON output."""
    if not isinstance(raw, dict):
        return None

    required = [
        "classification", "severity", "risk_score", "threat_type",
        "confidence", "evidence", "explanation", "recommended_actions",
    ]
    if any(field not in raw for field in required):
        return None

    classification = str(raw.get("classification", "")).strip().capitalize()
    if classification not in _VALID_CLASSIFICATIONS:
        return None

    severity = str(raw.get("severity", "")).strip().capitalize()
    if severity not in _VALID_SEVERITIES:
        return None

    threat_type = redact_text(str(raw.get("threat_type") or "Unknown")).strip()[:100]
    explanation = redact_text(str(raw.get("explanation") or "")).strip()[:1200]
    if not explanation:
        return None

    return {
        "classification": classification,
        "severity": severity,
        "risk_score": _clamp_int(raw.get("risk_score"), default=50),
        "threat_type": threat_type,
        "confidence": _clamp_int(raw.get("confidence"), default=50),
        "evidence": _sanitize_str_list(raw.get("evidence")),
        "explanation": explanation,
        "recommended_actions": _sanitize_str_list(raw.get("recommended_actions")),
        "ai_generated": True,
        "execution_allowed": False,
        "verification_note": "AI-generated interpretation. Verify against raw telemetry before acting.",
    }


def _minimize_alert_context(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Select only security-relevant alert fields and redact any sensitive values."""
    minimized = {k: alert[k] for k in _ALLOWED_ALERT_FIELDS if k in alert and alert[k] is not None}
    return redact_event(minimized)


class GeminiAnalyzer:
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

    def analyze_alert(self, alert: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Analyze a redacted security alert using Gemini API with strict output validation."""
        if not self.configured or not self.client:
            return None

        safe_alert = _minimize_alert_context(alert)

        prompt = f"""
You are an expert AI SOC Analyst. Analyze the following security alert and provide a triage assessment.

Follow these rules strictly:
- Analyze ONLY the information provided in the alert.
- Avoid claiming certainty when evidence is insufficient.
- Distinguish verified alert facts from AI interpretation.
- Distinguish benign activity from suspicious activity.
- Give practical recommendations for a human SOC analyst.
- NEVER instruct automatic execution of destructive actions or arbitrary commands.

Alert Data (redacted security metadata only):
{json.dumps(safe_alert, indent=2)}

Return strictly a JSON object with exactly these fields:
{{
  "classification": "Benign" or "Suspicious",
  "severity": "Low", "Medium", "High", or "Critical",
  "risk_score": <integer between 0 and 100>,
  "threat_type": "<short threat type>",
  "confidence": <integer between 0 and 100>,
  "evidence": ["<evidence 1>", "<evidence 2>"],
  "explanation": "<clear reasoning>",
  "recommended_actions": ["<action 1>", "<action 2>"]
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
                analysis_data = json.loads(response.text)
                validated = validate_analysis_output(analysis_data)
                if not validated:
                    print("Error: Gemini triage response failed schema validation.")
                return validated
            except json.JSONDecodeError as e:
                print(f"Error: Failed to parse AI response as JSON: {e}")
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
                            return validate_analysis_output(json.loads(response.text))
                        except Exception as fallback_e:
                            print(f"Error calling Gemini fallback model: {fallback_e}")
                            return None
                else:
                    print(f"Error calling Gemini API: {type(e).__name__}")
                    return None
