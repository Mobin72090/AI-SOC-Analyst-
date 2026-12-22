"""
SQLite Persistent Security Database Layer for AI SOC Analyst Platform.
Manages persistent storage for security events, incidents, incident relationships, and audit logs.
"""

import os
import json
import sqlite3
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from backend.config import DB_FILE_PATH
from backend.core.privacy import redact_event, redact_text

class SecurityDatabase:
    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or DB_FILE_PATH
        db_dir = os.path.dirname(os.path.abspath(self.db_path))
        os.makedirs(db_dir, exist_ok=True)
        self.init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def init_db(self):
        """Initialize database schema with tables and indexes."""
        with self._get_connection() as conn:
            # 1. Security Events Table
            conn.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                source TEXT NOT NULL,
                severity TEXT NOT NULL,
                hostname TEXT,
                username TEXT,
                source_ip TEXT,
                destination_ip TEXT,
                source_port INTEGER,
                destination_port INTEGER,
                process_name TEXT,
                process_id INTEGER,
                file_path TEXT,
                description TEXT,
                evidence_json TEXT,
                ingestion_time TEXT NOT NULL,
                is_real INTEGER NOT NULL,
                is_simulated INTEGER NOT NULL
            );
            """)

            # 2. Incidents Table
            conn.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                confidence INTEGER NOT NULL,
                attack_pattern TEXT,
                summary TEXT,
                key_evidence_json TEXT,
                recommended_priority TEXT,
                status TEXT NOT NULL,
                affected_assets_json TEXT,
                affected_users_json TEXT,
                is_real INTEGER NOT NULL,
                is_simulated INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """)

            # 3. Incident Events Join Table
            conn.execute("""
            CREATE TABLE IF NOT EXISTS incident_events (
                incident_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                PRIMARY KEY (incident_id, event_id)
            );
            """)

            # 4. Audit Logs Table
            conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                reason TEXT NOT NULL,
                detection_id TEXT,
                incident_id TEXT,
                analyst_approval TEXT NOT NULL,
                result TEXT NOT NULL,
                error TEXT
            );
            """)

            # Create Indexes
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_timestamp ON security_events(timestamp);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_event_type ON security_events(event_type);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events(severity);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_hostname ON security_events(hostname);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source ON security_events(source);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_is_real ON security_events(is_real);")
            conn.commit()

    def save_event(self, event: Dict[str, Any]) -> bool:
        """Insert or ignore normalized, privacy-redacted security event into database."""
        safe_event = redact_event(event)
        try:
            with self._get_connection() as conn:
                conn.execute("""
                INSERT OR IGNORE INTO security_events (
                    id, timestamp, event_type, source, severity, hostname, username,
                    source_ip, destination_ip, source_port, destination_port,
                    process_name, process_id, file_path, description, evidence_json,
                    ingestion_time, is_real, is_simulated
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, (
                    safe_event["id"],
                    safe_event["timestamp"],
                    safe_event["event_type"],
                    safe_event["source"],
                    safe_event["severity"],
                    safe_event.get("hostname"),
                    safe_event.get("username"),
                    safe_event.get("source_ip"),
                    safe_event.get("destination_ip"),
                    safe_event.get("source_port"),
                    safe_event.get("destination_port"),
                    safe_event.get("process_name"),
                    safe_event.get("process_id"),
                    safe_event.get("file_path"),
                    safe_event.get("description"),
                    json.dumps(safe_event.get("evidence", [])),
                    safe_event.get("ingestion_time", datetime.now(timezone.utc).isoformat()),
                    1 if safe_event.get("is_real") else 0,
                    1 if safe_event.get("is_simulated") else 0
                ))
                conn.commit()
                return True
        except Exception as e:
            print(f"[SecurityDatabase] Save event error: {e}")
            return False

    def get_events(
        self,
        limit: int = 100,
        offset: int = 0,
        severity: Optional[str] = None,
        event_type: Optional[str] = None,
        hostname: Optional[str] = None,
        source: Optional[str] = None,
        is_real: Optional[bool] = None
    ) -> List[Dict[str, Any]]:
        """Fetch historical security events with filtering & pagination."""
        query = "SELECT * FROM security_events WHERE 1=1"
        params: List[Any] = []

        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)
        if hostname:
            query += " AND hostname = ?"
            params.append(hostname)
        if source:
            query += " AND source = ?"
            params.append(source)
        if is_real is not None:
            query += " AND is_real = ?"
            params.append(1 if is_real else 0)

        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        events = []
        try:
            with self._get_connection() as conn:
                cursor = conn.execute(query, params)
                for row in cursor.fetchall():
                    ev = dict(row)
                    ev["evidence"] = json.loads(ev.pop("evidence_json", "[]") or "[]")
                    ev["is_real"] = bool(ev["is_real"])
                    ev["is_simulated"] = bool(ev["is_simulated"])
                    ev["event_id"] = ev["id"]
                    events.append(ev)
        except Exception as e:
            print(f"[SecurityDatabase] Get events error: {e}")
        return events

    def get_event_stats(self) -> Dict[str, Any]:
        """Return event aggregate metrics."""
        try:
            with self._get_connection() as conn:
                total = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
                real_count = conn.execute("SELECT COUNT(*) FROM security_events WHERE is_real = 1").fetchone()[0]
                sim_count = conn.execute("SELECT COUNT(*) FROM security_events WHERE is_simulated = 1").fetchone()[0]
                critical_count = conn.execute("SELECT COUNT(*) FROM security_events WHERE severity = 'Critical'").fetchone()[0]
                high_count = conn.execute("SELECT COUNT(*) FROM security_events WHERE severity = 'High'").fetchone()[0]
                
                return {
                    "total_events": total,
                    "real_events": real_count,
                    "simulated_events": sim_count,
                    "critical_events": critical_count,
                    "high_events": high_count
                }
        except Exception as e:
            print(f"[SecurityDatabase] Event stats error: {e}")
            return {"total_events": 0, "real_events": 0, "simulated_events": 0, "critical_events": 0, "high_events": 0}

    def save_incident(self, incident: Dict[str, Any]) -> bool:
        """Insert or replace correlated incident (redacted)."""
        safe_incident = redact_event(incident)
        now_iso = datetime.now(timezone.utc).isoformat()
        try:
            with self._get_connection() as conn:
                conn.execute("""
                INSERT OR REPLACE INTO incidents (
                    incident_id, title, severity, risk_score, confidence, attack_pattern,
                    summary, key_evidence_json, recommended_priority, status,
                    affected_assets_json, affected_users_json, is_real, is_simulated,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, (
                    safe_incident["incident_id"],
                    safe_incident["title"],
                    safe_incident["severity"],
                    safe_incident.get("risk_score", 50),
                    safe_incident.get("confidence", 80),
                    safe_incident.get("attack_pattern", "Security Anomaly"),
                    safe_incident.get("summary", ""),
                    json.dumps(safe_incident.get("key_evidence", [])),
                    safe_incident.get("recommended_priority", "Medium"),
                    safe_incident.get("status", "Open"),
                    json.dumps(safe_incident.get("affected_assets", [])),
                    json.dumps(safe_incident.get("affected_users", [])),
                    1 if safe_incident.get("is_real") else 0,
                    1 if safe_incident.get("is_simulated") else 0,
                    safe_incident.get("created_at", now_iso),
                    now_iso
                ))
                
                # Link incident event IDs
                for eid in safe_incident.get("alert_ids", []):
                    conn.execute("INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?);",
                                 (safe_incident["incident_id"], eid))
                conn.commit()
                return True
        except Exception as e:
            print(f"[SecurityDatabase] Save incident error: {e}")
            return False

    def get_incidents(self) -> List[Dict[str, Any]]:
        """Fetch all stored incidents."""
        incidents = []
        try:
            with self._get_connection() as conn:
                cursor = conn.execute("SELECT * FROM incidents ORDER BY updated_at DESC")
                for row in cursor.fetchall():
                    inc = dict(row)
                    inc["key_evidence"] = json.loads(inc.pop("key_evidence_json", "[]") or "[]")
                    inc["affected_assets"] = json.loads(inc.pop("affected_assets_json", "[]") or "[]")
                    inc["affected_users"] = json.loads(inc.pop("affected_users_json", "[]") or "[]")
                    inc["is_real"] = bool(inc["is_real"])
                    inc["is_simulated"] = bool(inc["is_simulated"])
                    
                    # Get linked alert_ids
                    rel_cur = conn.execute("SELECT event_id FROM incident_events WHERE incident_id = ?", (inc["incident_id"],))
                    inc["alert_ids"] = [r[0] for r in rel_cur.fetchall()]
                    incidents.append(inc)
        except Exception as e:
            print(f"[SecurityDatabase] Get incidents error: {e}")
        return incidents

    def log_audit_action(
        self,
        action: str,
        target: str,
        reason: str,
        analyst_approval: str,
        result: str,
        detection_id: Optional[str] = None,
        incident_id: Optional[str] = None,
        error: Optional[str] = None
    ) -> Dict[str, Any]:
        """Record defensive response action in audit_logs table (redacted)."""
        audit_id = f"AUD-{int(datetime.now(timezone.utc).timestamp()*1000)%1000000:06d}"
        timestamp = datetime.now(timezone.utc).isoformat()
        safe_target = redact_text(str(target or ""))
        safe_reason = redact_text(str(reason or ""))
        safe_error = redact_text(str(error)) if error is not None else None
        
        audit_entry = {
            "id": audit_id,
            "timestamp": timestamp,
            "action": action,
            "target": safe_target,
            "reason": safe_reason,
            "detection_id": detection_id,
            "incident_id": incident_id,
            "analyst_approval": analyst_approval,
            "result": result,
            "error": safe_error
        }

        try:
            with self._get_connection() as conn:
                conn.execute("""
                INSERT INTO audit_logs (id, timestamp, action, target, reason, detection_id, incident_id, analyst_approval, result, error)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """, (audit_id, timestamp, action, safe_target, safe_reason, detection_id, incident_id, analyst_approval, result, safe_error))
                conn.commit()
        except Exception as e:
            print(f"[SecurityDatabase] Log audit action error: {e}")

        return audit_entry

    def get_audit_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Fetch audit log history."""
        logs = []
        try:
            with self._get_connection() as conn:
                cursor = conn.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?", (limit,))
                for row in cursor.fetchall():
                    logs.append(dict(row))
        except Exception as e:
            print(f"[SecurityDatabase] Get audit logs error: {e}")
        return logs
