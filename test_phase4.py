import json
from alert_analyzer import AlertAnalyzer
from gemini_analyzer import GeminiAnalyzer

def test():
    # Load one alert
    analyzer = AlertAnalyzer("alerts.json")
    alert = analyzer.get_alert_by_id("ALT-1002")
    
    if not alert:
        print("Failed to load test alert.")
        return

    print(f"Testing Gemini analysis on alert: {alert['alert_id']} - {alert['event_type']}")
    
    gemini = GeminiAnalyzer()
    
    if not gemini.configured:
        print("\nGemini API key is not configured.")
        print("Please edit the .env file and add your GEMINI_API_KEY.")
        return
        
    print("\nSending alert to Gemini API...")
    analysis = gemini.analyze_alert(alert)
    
    if not analysis:
        print("Analysis failed.")
        return
        
    print("\n--- AI Analysis Result ---")
    print(f"Classification:      {analysis.get('classification')}")
    print(f"Severity:            {analysis.get('severity')}")
    print(f"Risk Score:          {analysis.get('risk_score')}")
    print(f"Threat Type:         {analysis.get('threat_type')}")
    print(f"Confidence:          {analysis.get('confidence')}")
    print(f"Evidence:            {', '.join(analysis.get('evidence', []))}")
    print(f"Explanation:         {analysis.get('explanation')}")
    print("Recommended Actions:")
    for action in analysis.get('recommended_actions', []):
        print(f"  - {action}")

if __name__ == "__main__":
    test()
