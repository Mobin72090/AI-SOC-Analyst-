import os
import json
import time
from google import genai
from google.genai import types
from typing import List, Dict, Any, Optional
from dotenv import load_dotenv

class IncidentCorrelator:
    def __init__(self):
        load_dotenv()
        self.api_key = os.environ.get("GEMINI_API_KEY")
        if not self.api_key or self.api_key == "your_api_key_here":
            self.configured = False
            print("Warning: GEMINI_API_KEY is not configured or is set to default.")
        else:
            self.configured = True
            self.client = genai.Client(
                api_key=self.api_key,
                http_options=types.HttpOptions(timeout=15000)
            )

    def correlate_alerts(self, alerts: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Correlates multiple alerts into incidents using Gemini AI."""
        if not self.configured:
            print("Error: Gemini API key is not configured. Please add it to the .env file.")
            return None
            
        if not alerts:
            print("Warning: Empty alert list provided for correlation.")
            return {"incidents": []}

        prompt = f"""
You are an expert AI SOC Analyst. Your task is to analyze the following list of security alerts, identify relationships between them, and group them into logical security incidents.

Look for relationships such as:
- Same source IP or destination IP
- Same username or targeted asset
- Close timestamps
- Related attack techniques (e.g., failed logins followed by a successful login and privilege escalation)

Follow these rules strictly:
- Group related alerts into incidents.
- An incident can contain one or multiple alerts. It is fine if some alerts remain as single-alert incidents if they are unrelated to others.
- Do not claim certainty when evidence is insufficient.
- NEVER execute or instruct the application to automatically execute destructive actions.

Alert Data:
{json.dumps(alerts, indent=2)}

Return the analysis strictly as a JSON object with exactly the following structure:
{{
  "incidents": [
    {{
      "incident_id": "INC-001",
      "alert_ids": ["ALT-1002", "ALT-1005"],
      "title": "Possible Coordinated Attack",
      "severity": "Low", "Medium", "High", or "Critical",
      "risk_score": <integer between 0 and 100>,
      "confidence": <integer between 0 and 100>,
      "attack_pattern": "<short description, e.g. 'Credential Attack'>",
      "summary": "<short explanation of why these alerts appear related>",
      "key_evidence": [
        "<evidence 1>",
        "<evidence 2>"
      ],
      "recommended_priority": "<e.g. 'Investigate immediately', 'Monitor', etc.>"
    }}
  ]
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
                    config=types.GenerateContentConfig(
                        response_mime_type="application/json"
                    )
                )
                result_text = response.text
                
                # Safely parse JSON
                correlation_data = json.loads(result_text)
                
                if "incidents" not in correlation_data:
                    print("Error: AI response is missing the 'incidents' field.")
                    return None
                    
                # Basic validation of the first incident if it exists
                if correlation_data["incidents"]:
                    first_incident = correlation_data["incidents"][0]
                    required_fields = ["incident_id", "alert_ids", "title", "severity", 
                                       "risk_score", "confidence", "attack_pattern", 
                                       "summary", "key_evidence", "recommended_priority"]
                    missing_fields = [f for f in required_fields if f not in first_incident]
                    if missing_fields:
                        print(f"Error: AI response incidents are missing required fields: {missing_fields}")
                        return None
                        
                return correlation_data
                
            except json.JSONDecodeError as e:
                print(f"Error: Failed to parse AI response as JSON: {e}")
                return None
            except Exception as e:
                error_str = str(e)
                if "503" in error_str or "UNAVAILABLE" in error_str or "429" in error_str or "RESOURCE_EXHAUSTED" in error_str:
                    if attempt < len(retry_delays):
                        delay = retry_delays[attempt]
                        print(f"Warning: Gemini API 503 Unavailable. Retrying in {delay} seconds...")
                        time.sleep(delay)
                    else:
                        print(f"Error: Gemini API remains unavailable after {len(retry_delays)} retries.")
                        print(f"Attempting fallback model: {fallback_model}...")
                        try:
                            response = self.client.models.generate_content(
                                model=fallback_model,
                                contents=prompt,
                                config=types.GenerateContentConfig(
                                    response_mime_type="application/json"
                                )
                            )
                            return json.loads(response.text)
                        except Exception as fallback_e:
                            print(f"Error calling Gemini API fallback model: {fallback_e}")
                            return None
                else:
                    print(f"Error calling Gemini API: {e}")
                    return None
