"""
Transparent Defensive Risk Calculation Engine for AI SOC Analyst Platform.
Calculates 0-100 normalized security risk scores with clear mathematical explanations.
"""

from typing import List, Dict, Any

class RiskEngine:
    """Calculates transparent, deterministic 0-100 risk score for security telemetry."""
    
    @staticmethod
    def calculate_risk(events: List[Dict[str, Any]], detections: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not events and not detections:
            return {
                "overall_risk_score": 15,
                "risk_status": "LOW",
                "classification": "LOW",
                "explanation": "No active threat detections or critical security anomalies flagged.",
                "distribution": {"critical": 0, "high": 0, "medium": 0, "low": 0}
            }

        # Count event severities
        critical_cnt = sum(1 for e in events if e.get("severity") == "Critical")
        high_cnt = sum(1 for e in events if e.get("severity") == "High")
        medium_cnt = sum(1 for e in events if e.get("severity") == "Medium")
        low_cnt = sum(1 for e in events if e.get("severity") == "Low")

        # Base calculation
        base_score = 15
        base_score += (critical_cnt * 20) + (high_cnt * 12) + (medium_cnt * 5) + (low_cnt * 1)
        
        # Add detection weights
        for d in detections:
            if d.get("severity") == "Critical":
                base_score += 15
            elif d.get("severity") == "High":
                base_score += 10
            elif d.get("severity") == "Medium":
                base_score += 5

        # Check for multi-stage kill chain detection
        if any(d.get("detection_id") == "DET-012" for d in detections):
            base_score = max(base_score, 88)

        final_score = min(98, max(5, base_score))

        # Classify status
        if final_score >= 75:
            risk_status = "CRITICAL"
        elif final_score >= 50:
            risk_status = "HIGH"
        elif final_score >= 25:
            risk_status = "MEDIUM"
        else:
            risk_status = "LOW"

        explanation = (
            f"Overall risk calculated at {final_score}/100 [{risk_status}] based on "
            f"{len(events)} telemetry events and {len(detections)} threat detections "
            f"({critical_cnt} Critical, {high_cnt} High, {medium_cnt} Medium)."
        )

        return {
            "overall_risk_score": final_score,
            "risk_status": risk_status,
            "classification": risk_status,
            "explanation": explanation,
            "distribution": {
                "critical": critical_cnt,
                "high": high_cnt,
                "medium": medium_cnt,
                "low": low_cnt
            }
        }
