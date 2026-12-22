import json
from alert_analyzer import AlertAnalyzer
from incident_correlator import IncidentCorrelator
from incident_investigator import IncidentInvestigator

def test():
    analyzer = AlertAnalyzer("alerts.json")
    alerts = analyzer.get_alerts()
    
    if not alerts:
        print("Failed to load alerts.")
        return

    correlator = IncidentCorrelator()
    if not correlator.configured:
        print("Gemini API key is not configured.")
        return
        
    print("Sending alerts for correlation...")
    result = correlator.correlate_alerts(alerts)
    
    if not result or "incidents" not in result or not result["incidents"]:
        print("Correlation failed.")
        return
        
    incidents = result["incidents"]
    incident_to_investigate = incidents[0] 
    
    print(f"\nSelected Incident for Investigation: {incident_to_investigate.get('incident_id')} - {incident_to_investigate.get('title')}")
    
    alert_ids = incident_to_investigate.get("alert_ids", [])
    associated_alerts = [a for a in alerts if a["alert_id"] in alert_ids]
    
    investigator = IncidentInvestigator()
    print("\nSending incident to Gemini API for investigation...")
    investigation = investigator.investigate_incident(incident_to_investigate, associated_alerts)
    
    if not investigation:
        print("Investigation failed.")
        return
        
    print(f"\n--- Investigation Result ---")
    print(f"Attack Summary: {investigation.get('attack_summary')}")
    print(f"Timeline Events: {len(investigation.get('timeline', []))}")
    print(f"MITRE Techniques: {len(investigation.get('mitre_attack', []))}")
    
    required_fields = ["incident_id", "attack_summary", "attack_stage", "timeline", "attack_progression", "affected_assets", "affected_users", "mitre_attack", "risk_explanation", "key_findings", "next_investigation_steps"]
    
    missing = [f for f in required_fields if f not in investigation]
    if missing:
        print(f"Validation failed. Missing fields: {missing}")
    else:
        print("\nSuccess: Phase 7 test completed successfully. All required JSON fields present.")

if __name__ == "__main__":
    test()
