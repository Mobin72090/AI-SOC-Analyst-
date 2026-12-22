"""
Incident Correlation Engine for AI SOC Analyst Platform.
Combines:
1. Deterministic relationship-based correlation (hostname, username, external source IP,
   process metadata, temporal window) with stable deduplicated incident IDs.
2. Optional Gemini AI correlation with strict input redaction and full-array schema validation.
"""

import os
import json
import time
import hashlib
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional, Set, Tuple
from google import genai
from google.genai import types
from dotenv import load_dotenv

from backend.core.privacy import redact_event, redact_text

_GENERIC_USERS = {"", "unknown", "anonymous", "system", "guest", "n/a", "none"}
_IGNORED_IPS = {"", "127.0.0.1", "::1", "0.0.0.0", "n/a", "none", "localhost"}
_BASELINE_TYPES = {"NORMAL_LOGIN", "LOGIN_SUCCESS", "ENDPOINT_MONITOR_INITIALIZED", "CONFIGURATION_CHANGE"}
_VALID_SEVERITIES = {"Low", "Medium", "High", "Critical"}
_SEV_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
_WINDOW_SECONDS = 1800  # 30 minutes


def _parse_ts(ts: Any) -> Optional[float]:
    if not ts or not isinstance(ts, str):
        return None
    s = ts.strip()
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _norm_type(event: Dict[str, Any]) -> str:
    return str(event.get("event_type") or "").strip().upper().replace(" ", "_")


def _eid(event: Dict[str, Any]) -> str:
    return str(event.get("alert_id") or event.get("event_id") or event.get("id") or "")


def _relationship_reasons(a: Dict[str, Any], b: Dict[str, Any]) -> List[str]:
    """Return human-readable reasons linking two events, or empty list if unrelated."""
    reasons: List[str] = []

    ip_a = str(a.get("source_ip") or "").strip().lower()
    ip_b = str(b.get("source_ip") or "").strip().lower()
    if ip_a and ip_a == ip_b and ip_a not in _IGNORED_IPS:
        reasons.append(f"shared source IP ({ip_a})")

    user_a = str(a.get("username") or "").strip().lower()
    user_b = str(b.get("username") or "").strip().lower()
    if user_a and user_a == user_b and user_a not in _GENERIC_USERS:
        reasons.append(f"shared username ({user_a})")

    host_a = str(a.get("hostname") or a.get("affected_asset") or a.get("asset") or "").strip().lower()
    host_b = str(b.get("hostname") or b.get("affected_asset") or b.get("asset") or "").strip().lower()
    if host_a and host_a == host_b and host_a not in {"unknown", "n/a"}:
        reasons.append(f"shared host ({host_a})")

    proc_a = str(a.get("process_name") or "").strip().lower()
    proc_b = str(b.get("process_name") or "").strip().lower()
    if proc_a and proc_a == proc_b and proc_a not in {"unknown", "n/a"}:
        reasons.append(f"shared process ({proc_a})")

    if not reasons:
        return []

    # Require temporal proximity when both timestamps are parseable
    ts_a = _parse_ts(a.get("timestamp"))
    ts_b = _parse_ts(b.get("timestamp"))
    if ts_a is not None and ts_b is not None:
        delta = abs(ts_a - ts_b)
        if delta > _WINDOW_SECONDS:
            return []
        reasons.append(f"within {int(delta // 60)}m window")

    return reasons


def correlate_events_deterministic(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Deterministically group events into deduplicated incidents ONLY when meaningful
    relationships exist (source IP, username, host, or process within 30 minutes).
    Excludes benign baseline events from forming incidents.
    """
    candidates: List[Dict[str, Any]] = []
    seen_eids: Set[str] = set()
    for evt in events:
        if _norm_type(evt) in _BASELINE_TYPES:
            continue
        sev = str(evt.get("severity") or "Low").capitalize()
        if sev == "Low":
            continue
        eid = _eid(evt)
        if not eid or eid in seen_eids:
            continue
        seen_eids.add(eid)
        candidates.append(evt)

    if not candidates:
        return []

    # Union-Find grouping by verified pairwise relationships
    parent = list(range(len(candidates)))
    edge_reasons: Dict[Tuple[int, int], List[str]] = {}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x: int, y: int) -> None:
        rx, ry = find(x), find(y)
        if rx != ry:
            parent[ry] = rx

    for i in range(len(candidates)):
        for j in range(i + 1, len(candidates)):
            reasons = _relationship_reasons(candidates[i], candidates[j])
            if reasons:
                union(i, j)
                edge_reasons[(i, j)] = reasons

    groups: Dict[int, List[int]] = {}
    for idx in range(len(candidates)):
        groups.setdefault(find(idx), []).append(idx)

    incidents: List[Dict[str, Any]] = []
    seen_incident_ids: Set[str] = set()

    for member_indices in groups.values():
        group_events = [candidates[i] for i in member_indices]
        sorted_eids = sorted(_eid(e) for e in group_events)
        inc_hash = hashlib.sha256("|".join(sorted_eids).encode("utf-8")).hexdigest()[:8].upper()
        incident_id = f"INC-{inc_hash}"
        if incident_id in seen_incident_ids:
            continue
        seen_incident_ids.add(incident_id)

        # Collect readable link reasons inside this group
        link_notes: Set[str] = set()
        for (i, j), reasons in edge_reasons.items():
            if i in member_indices and j in member_indices:
                link_notes.update(reasons)

        highest_sev = max(
            (str(e.get("severity") or "Medium").capitalize() for e in group_events),
            key=lambda s: _SEV_RANK.get(s, 2),
        )
        assets = sorted({
            str(e.get("hostname") or e.get("affected_asset") or e.get("asset"))
            for e in group_events
            if e.get("hostname") or e.get("affected_asset") or e.get("asset")
        })
        users = sorted({
            str(e.get("username"))
            for e in group_events
            if e.get("username") and str(e.get("username")).strip().lower() not in _GENERIC_USERS
        })
        stages = list(dict.fromkeys(_norm_type(e) for e in group_events))
        attack_pattern = " -> ".join(stages[:4]) if len(stages) > 1 else stages[0]

        if len(group_events) == 1:
            correlation_reason = "Standalone notable security event (no related events within 30m window)."
        else:
            note_text = ", ".join(sorted(link_notes)) if link_notes else "temporal & contextual overlap"
            correlation_reason = f"Grouped {len(group_events)} events due to: {note_text}."

        base_risk = {"Critical": 80, "High": 65, "Medium": 42, "Low": 20}.get(highest_sev, 40)
        risk_score = min(96, base_risk + min(15, (len(group_events) - 1) * 5))
        confidence = min(95, 72 + (len(group_events) - 1) * 6)

        is_real = any(bool(e.get("is_real")) for e in group_events)
        incidents.append({
            "incident_id": incident_id,
            "alert_ids": sorted_eids,
            "title": f"Correlated {highest_sev} Incident: {stages[0].replace('_', ' ').title()}",
            "severity": highest_sev,
            "risk_score": risk_score,
            "confidence": confidence,
            "attack_pattern": attack_pattern,
            "summary": correlation_reason,
            "correlation_reason": correlation_reason,
            "key_evidence": [
                redact_text(f"{e.get('event_type')} on {e.get('hostname') or e.get('affected_asset') or 'host'}: {e.get('description', '')}")[:160]
                for e in group_events[:4]
            ],
            "recommended_priority": (
                "Investigate Immediately" if highest_sev == "Critical"
                else ("High Priority" if highest_sev == "High" else "Review & Monitor")
            ),
            "status": "Open",
            "affected_assets": assets,
            "affected_users": users,
            "is_real": is_real,
            "is_simulated": not is_real,
            "ai_generated": False,
        })

    incidents.sort(key=lambda x: x["risk_score"], reverse=True)
    return incidents


def _validate_ai_correlation(raw: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict) or not isinstance(raw.get("incidents"), list):
        return None

    required = [
        "incident_id", "alert_ids", "title", "severity",
        "risk_score", "confidence", "attack_pattern",
        "summary", "key_evidence", "recommended_priority",
    ]
    cleaned: List[Dict[str, Any]] = []
    seen_ids: Set[str] = set()

    for inc in raw["incidents"]:
        if not isinstance(inc, dict) or any(f not in inc for f in required):
            continue
        inc_id = redact_text(str(inc["incident_id"])).strip()[:40]
        if not inc_id or inc_id in seen_ids:
            continue
        seen_ids.add(inc_id)

        severity = str(inc.get("severity", "Medium")).strip().capitalize()
        if severity not in _VALID_SEVERITIES:
            severity = "Medium"

        try:
            risk_score = max(0, min(100, int(round(float(inc.get("risk_score", 50))))))
        except (TypeError, ValueError):
            risk_score = 50
        try:
            confidence = max(0, min(100, int(round(float(inc.get("confidence", 50))))))
        except (TypeError, ValueError):
            confidence = 50

        alert_ids = list(dict.fromkeys(str(a) for a in (inc.get("alert_ids") or []) if isinstance(a, (str, int))))
        if not alert_ids:
            continue

        cleaned.append({
            "incident_id": inc_id,
            "alert_ids": alert_ids,
            "title": redact_text(str(inc["title"]))[:140],
            "severity": severity,
            "risk_score": risk_score,
            "confidence": confidence,
            "attack_pattern": redact_text(str(inc["attack_pattern"]))[:140],
            "summary": redact_text(str(inc["summary"]))[:600],
            "key_evidence": [redact_text(str(ev))[:240] for ev in (inc.get("key_evidence") or [])[:6]],
            "recommended_priority": redact_text(str(inc["recommended_priority"]))[:80],
            "status": "Open",
            "affected_assets": [str(a) for a in (inc.get("affected_assets") or [])[:10]] if isinstance(inc.get("affected_assets"), list) else [],
            "affected_users": [str(u) for u in (inc.get("affected_users") or [])[:10]] if isinstance(inc.get("affected_users"), list) else [],
            "ai_generated": True,
            "execution_allowed": False,
        })

    if not cleaned:
        return None
    return {"incidents": cleaned}


class IncidentCorrelator:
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

    def correlate_deterministic(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Expose deterministic correlation directly on the correlator instance."""
        return correlate_events_deterministic(events)

    def correlate_alerts(self, alerts: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Correlate redacted alerts into incidents using Gemini AI with full schema validation."""
        if not self.configured or not self.client:
            return None
        if not alerts:
            return {"incidents": []}

        # Send only minimal redacted security fields
        safe_alerts = [
            redact_event({
                k: a[k]
                for k in ("alert_id", "event_id", "timestamp", "source_ip", "destination_ip",
                          "username", "event_type", "severity", "affected_asset", "hostname",
                          "process_name", "description")
                if k in a and a[k] is not None
            })
            for a in alerts[:25]
        ]

        prompt = f"""
You are an expert AI SOC Analyst. Group the following redacted security alerts into logical incidents.

Rules:
- Group alerts ONLY when meaningful relationships exist (shared IP, user, host, process, close timestamps, or plausible attack progression).
- Leave unrelated alerts independent; do not force unrelated alerts together.
- Avoid duplicate incident IDs or duplicate alert IDs within an incident.
- Never claim certainty without evidence and never instruct destructive automatic actions.

Alert Data:
{json.dumps(safe_alerts, indent=2)}

Return strictly a JSON object:
{{
  "incidents": [
    {{
      "incident_id": "INC-001",
      "alert_ids": ["ALT-1002"],
      "title": "Descriptive title",
      "severity": "Low", "Medium", "High", or "Critical",
      "risk_score": <integer 0-100>,
      "confidence": <integer 0-100>,
      "attack_pattern": "<short pattern>",
      "summary": "<clear analyst explanation of why these alerts are related>",
      "key_evidence": ["<evidence 1>"],
      "recommended_priority": "<priority>"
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
                    config=types.GenerateContentConfig(response_mime_type="application/json"),
                )
                return _validate_ai_correlation(json.loads(response.text))
            except json.JSONDecodeError as e:
                print(f"Error: Failed to parse AI correlation JSON: {e}")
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
                            return _validate_ai_correlation(json.loads(response.text))
                        except Exception as fallback_e:
                            print(f"Error calling Gemini correlation fallback: {fallback_e}")
                            return None
                else:
                    print(f"Error calling Gemini correlation API: {type(e).__name__}")
                    return None
