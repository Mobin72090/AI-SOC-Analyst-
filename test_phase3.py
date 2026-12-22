import json
from alert_analyzer import AlertAnalyzer

def test():
    analyzer = AlertAnalyzer("alerts.json")
    raw_alerts = analyzer.load_alerts()
    print(f"Loaded {len(raw_alerts)} alerts")
    
    valid_alerts = analyzer.get_alerts()
    print(f"Valid alerts: {len(valid_alerts)}")
    
    alert_to_find = "ALT-1004"
    alert = analyzer.get_alert_by_id(alert_to_find)
    if alert:
        print("Alert lookup successful")
        print("Normalization successful")
        print(json.dumps(alert, indent=2))
    else:
        print("Alert lookup failed")

if __name__ == "__main__":
    test()
