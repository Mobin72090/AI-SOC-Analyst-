"""
Transparent Defensive Risk Calculation Engine for AI SOC Analyst Platform.
Calculates reproducible 0-100 security risk scores considering severity, confidence,
diminishing returns on repeated events, and avoiding double-counting of correlated events.
"""

from typing import List, Dict, Any, Set

# Base points for detection severities (scaled by confidence)
_DETECTION_WEIGHTS = {
    "Critical": 44.0,
    "High": 22.0,
    "Medium": 11.0,
    "Low": 3.0,
}

# Diminishing-return factor for each additional detection in the same severity bucket
_DECAY_FACTORS = (1.0, 0.5, 0.25)

# Capped residual contribution for raw events NOT already covered by any detection
_UNCORRELATED_EVENT_WEIGHTS = {
    "Critical": 16.0,
    "High": 8.0,
    "Medium": 3.0,
    "Low": 0.2,
}
_UNCORRELATED_CAP = 16.0


def _eid(event: Dict[str, Any]) -> str:
    return str(event.get("id") or event.get("event_id") or event.get("alert_id") or "")


class RiskEngine:
    """Calculates transparent, deterministic 0-100 risk score for security telemetry."""

    @staticmethod
    def calculate_risk(events: List[Dict[str, Any]], detections: List[Dict[str, Any]]) -> Dict[str, Any]:
        # Severity distribution of all events
        critical_cnt = sum(1 for e in events if str(e.get("severity")).capitalize() == "Critical")
        high_cnt = sum(1 for e in events if str(e.get("severity")).capitalize() == "High")
        medium_cnt = sum(1 for e in events if str(e.get("severity")).capitalize() == "Medium")
        low_cnt = sum(1 for e in events if str(e.get("severity")).capitalize() == "Low")

        distribution = {
            "critical": critical_cnt,
            "high": high_cnt,
            "medium": medium_cnt,
            "low": low_cnt,
        }

        if not events and not detections:
            return {
                "overall_risk_score": 5,
                "risk_status": "LOW",
                "classification": "LOW",
                "explanation": "Risk score 5/100 [LOW]: No telemetry events or active threat detections observed.",
                "distribution": distribution,
                "breakdown": {
                    "baseline": 5.0,
                    "detection_score": 0.0,
                    "uncorrelated_event_score": 0.0,
                    "multi_stage_bonus": 0.0,
                    "covered_event_count": 0,
                    "uncorrelated_event_count": 0,
                },
            }

        # 1. Track which event IDs are already covered by detections to avoid double-counting
        covered_event_ids: Set[str] = set()
        for det in detections:
            for eid in det.get("event_ids") or []:
                if eid:
                    covered_event_ids.add(str(eid))

        # 2. Score detections weighted by severity & confidence with diminishing returns
        # Deduplicate detections by detection_id (keep highest confidence instance)
        unique_dets: Dict[str, Dict[str, Any]] = {}
        for det in detections:
            did = str(det.get("detection_id") or det.get("rule_name") or id(det))
            prev = unique_dets.get(did)
            if prev is None or (det.get("confidence", 0) > prev.get("confidence", 0)):
                unique_dets[did] = det

        sorted_dets = sorted(
            unique_dets.values(),
            key=lambda d: (
                {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}.get(str(d.get("severity")).capitalize(), 0),
                int(d.get("confidence") or 50),
            ),
            reverse=True,
        )

        detection_score = 0.0
        multi_stage_bonus = 0.0
        bucket_counts: Dict[str, int] = {}

        for det in sorted_dets:
            did = str(det.get("detection_id") or "")
            if did == "DET-012":
                # Multi-stage correlation bonus applied once, separately
                conf_factor = max(0.2, min(1.0, float(det.get("confidence") or 80) / 100.0))
                multi_stage_bonus = round(14.0 * conf_factor, 2)
                continue

            sev = str(det.get("severity") or "Medium").capitalize()
            base_w = _DETECTION_WEIGHTS.get(sev, 5.0)
            conf_factor = max(0.2, min(1.0, float(det.get("confidence") or 75) / 100.0))
            idx = bucket_counts.get(sev, 0)
            decay = _DECAY_FACTORS[idx] if idx < len(_DECAY_FACTORS) else 0.1
            bucket_counts[sev] = idx + 1
            detection_score += base_w * conf_factor * decay

        detection_score = round(min(78.0, detection_score), 2)

        # 3. Residual score ONLY for events not already represented in any detection
        uncorrelated_events = [e for e in events if _eid(e) not in covered_event_ids]
        raw_uncorrelated = 0.0
        for e in uncorrelated_events:
            sev = str(e.get("severity") or "Low").capitalize()
            raw_uncorrelated += _UNCORRELATED_EVENT_WEIGHTS.get(sev, 0.5)
        uncorrelated_score = round(min(_UNCORRELATED_CAP, raw_uncorrelated), 2)

        # 4. Combine reproducibly into 0..100
        baseline = 5.0
        total = baseline + detection_score + uncorrelated_score + multi_stage_bonus
        final_score = int(round(max(0.0, min(100.0, total))))

        # 5. Classify into standard bands: LOW (0-24), MEDIUM (25-49), HIGH (50-74), CRITICAL (75-100)
        if final_score >= 75:
            risk_status = "CRITICAL"
        elif final_score >= 50:
            risk_status = "HIGH"
        elif final_score >= 25:
            risk_status = "MEDIUM"
        else:
            risk_status = "LOW"

        explanation = (
            f"Risk score {final_score}/100 [{risk_status}] = "
            f"baseline ({baseline:g}) + detections ({detection_score:g} across {len(unique_dets)} unique rule(s), "
            f"confidence-weighted with diminishing returns) + uncorrelated events ({uncorrelated_score:g} for "
            f"{len(uncorrelated_events)} event(s)) + multi-stage bonus ({multi_stage_bonus:g}). "
            f"Event counts: {critical_cnt} Critical, {high_cnt} High, {medium_cnt} Medium, {low_cnt} Low."
        )

        return {
            "overall_risk_score": final_score,
            "risk_status": risk_status,
            "classification": risk_status,
            "explanation": explanation,
            "distribution": distribution,
            "breakdown": {
                "baseline": baseline,
                "detection_score": detection_score,
                "uncorrelated_event_score": uncorrelated_score,
                "multi_stage_bonus": multi_stage_bonus,
                "covered_event_count": len(events) - len(uncorrelated_events),
                "uncorrelated_event_count": len(uncorrelated_events),
            },
        }
