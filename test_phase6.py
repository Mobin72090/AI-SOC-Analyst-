import json
from alert_analyzer import AlertAnalyzer
from incident_correlator import IncidentCorrelator

def test():
    analyzer = AlertAnalyzer("alerts.json")
    alerts = analyzer.get_alerts()
    
    if not alerts:
        print("Failed to load alerts.")
        return

    print(f"Loaded {len(alerts)} alerts. Testing Gemini incident correlation...")
    
    correlator = IncidentCorrelator()
    
    if not correlator.configured:
        print("\nGemini API key is not configured. Cannot perform correlation.")
        return
        
    print("\nSending all alerts to Gemini API for correlation...")
    result = correlator.correlate_alerts(alerts)
    
    if not result or "incidents" not in result:
        print("Correlation failed.")
        return
        
    incidents = result["incidents"]
    print(f"\n--- Correlation Result: Found {len(incidents)} Incidents ---")
    
    for inc in incidents:
        print(f"\nIncident: {inc.get('incident_id')} - {inc.get('title')}")
        print(f"Severity: {inc.get('severity')}")
        print(f"Risk Score: {inc.get('risk_score')}")
        print(f"Alert IDs: {', '.join(inc.get('alert_ids', []))}")
        print(f"Pattern: {inc.get('attack_pattern')}")
        
    print("\nSuccess: Phase 6 test completed successfully.")

if __name__ == "__main__":
    test()
