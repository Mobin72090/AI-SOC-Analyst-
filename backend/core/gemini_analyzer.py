import os
import json
from google import genai
from google.genai import types
from typing import Dict, Any, Optional
from dotenv import load_dotenv

class GeminiAnalyzer:
    def __init__(self):
        load_dotenv()
        self.api_key = os.environ.get("GEMINI_API_KEY")
        if not self.api_key or self.api_key == "your_api_key_here":
            self.configured = False
            print("Warning: GEMINI_API_KEY is not configured or is set to default.")
        else:
            self.configured = True
            # Initialize the new genai Client with an explicit request timeout
            self.client = genai.Client(
                api_key=self.api_key,
                http_options=types.HttpOptions(timeout=15000)
            )

    def analyze_alert(self, alert: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Analyzes a normalized alert using the Gemini API and returns a structured response."""
        if not self.configured:
            print("Error: Gemini API key is not configured. Please add it to the .env file.")
            return None

        prompt = f"""
You are an expert AI SOC Analyst. Your task is to analyze the following security alert and provide a triage assessment.

Follow these rules strictly:
- Analyze ONLY the information provided in the alert.
- Avoid claiming certainty when evidence is insufficient.
- Explain the reasoning clearly.
- Distinguish benign activity from suspicious activity.
- Give practical recommendations for a human SOC analyst.
- NEVER execute or instruct the application to automatically execute destructive actions.

Alert Data:
{json.dumps(alert, indent=2)}

Return the analysis strictly as a JSON object with exactly the following fields and format:
{{
  "classification": "Benign" or "Suspicious",
  "severity": "Low", "Medium", "High", or "Critical",
  "risk_score": <integer between 0 and 100>,
  "threat_type": "<short description of threat type, e.g. 'Brute Force', 'Normal Login'>",
  "confidence": <integer between 0 and 100>,
  "evidence": ["<evidence 1>", "<evidence 2>"],
  "explanation": "<detailed explanation of your reasoning>",
  "recommended_actions": ["<action 1>", "<action 2>"]
}}
"""
        import time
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
                analysis_data = json.loads(result_text)
                
                # Validate required fields
                required_fields = ["classification", "severity", "risk_score", "threat_type", 
                                   "confidence", "evidence", "explanation", "recommended_actions"]
                
                missing_fields = [f for f in required_fields if f not in analysis_data]
                if missing_fields:
                    print(f"Error: AI response is missing required fields: {missing_fields}")
                    return None
                    
                return analysis_data
                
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

