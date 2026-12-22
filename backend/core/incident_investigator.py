import os
import json
import time
from google import genai
from google.genai import types
from typing import List, Dict, Any, Optional
from dotenv import load_dotenv

class IncidentInvestigator:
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

    def investigate_incident(self, incident: Dict[str, Any], alerts: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Investigates a correlated security incident and reconstructs the attack story using Gemini AI."""
        if not self.configured:
            print("Error: Gemini API key is not configured. Please add it to the .env file.")
            return None
            
        if not incident or not alerts:
            print("Warning: Missing incident or alerts data for investigation.")
            return None

        prompt = f"""
You are an expert AI SOC Analyst. Your task is to investigate a correlated security incident and reconstruct the likely attack story based on the provided alerts.

Follow these rules strictly:
- Do not invent evidence that is not present in the supplied alerts.
- If something cannot be determined, explicitly state that it is unknown or requires verification.
- Clearly distinguish confirmed evidence from AI interpretation.
- NEVER execute or instruct the application to automatically execute destructive actions.

Incident Data:
{json.dumps(incident, indent=2)}

Associated Alerts Data:
{json.dumps(alerts, indent=2)}

Return the analysis strictly as a JSON object with exactly the following structure:
{{
  "incident_id": "{incident.get('incident_id', 'UNKNOWN')}",
  "attack_summary": "<Short explanation of the overall incident>",
  "attack_stage": "<e.g., Initial Access, Execution, Persistence, Exfiltration>",
  "timeline": [
    {{
      "timestamp": "<timestamp>",
      "alert_id": "<alert ID>",
      "event": "<event name>",
      "significance": "<why this matters>"
    }}
  ],
  "attack_progression": [
    "<Step 1>",
    "<Step 2>"
  ],
  "affected_assets": [
    "<asset 1>"
  ],
  "affected_users": [
    "<user 1>"
  ],
  "mitre_attack": [
    {{
      "technique_id": "<e.g., T1078>",
      "technique_name": "<name>",
      "reason": "<why this applies>"
    }}
  ],
  "risk_explanation": "<Explain why this incident received its risk score>",
  "key_findings": [
    "<Finding 1>"
  ],
  "next_investigation_steps": [
    "<Step 1>"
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
                investigation_data = json.loads(result_text)
                
                required_fields = ["incident_id", "attack_summary", "attack_stage", "timeline", 
                                   "attack_progression", "affected_assets", "affected_users", 
                                   "mitre_attack", "risk_explanation", "key_findings", 
                                   "next_investigation_steps"]
                                   
                missing_fields = [f for f in required_fields if f not in investigation_data]
                if missing_fields:
                    print(f"Error: AI response missing required fields: {missing_fields}")
                    return None
                    
                return investigation_data
                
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
