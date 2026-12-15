"""
storage/database.py
===================
Thread-safe SQLite Forensic Vault in WAL mode for SentinelEDR Phase 4.

Tables:
  - events             : All ingested TelemetryEvent records + latency/score
  - alerts             : Flagged anomalies (threat_score >= threshold or Sigma hit)
  - attack_chains      : Multi-stage correlated attack trees + NetworkX JSON
  - forensic_snapshots : Pre-kill forensic state captured before containment
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from telemetry.schema import TelemetryEvent

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = _PROJECT_ROOT / "data" / "sentineledr.db"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def score_to_severity(threat_score: float) -> str:
    if threat_score >= 85.0:
        return "CRITICAL"
    if threat_score >= 65.0:
        return "HIGH"
    if threat_score >= 40.0:
        return "MEDIUM"
    return "LOW"


class ForensicDatabase:
    """Thread-safe SQLite WAL persistence layer for SentinelEDR."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=15.0,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_id INTEGER NOT NULL,
                    event_type TEXT,
                    process_id INTEGER,
                    process_guid TEXT,
                    image TEXT,
                    command_line TEXT,
                    parent_process_id INTEGER,
                    parent_image TEXT,
                    user TEXT,
                    dest_ip TEXT,
                    dest_port INTEGER,
                    protocol TEXT,
                    target_process_id INTEGER,
                    target_image TEXT,
                    target_filename TEXT,
                    query_name TEXT,
                    threat_score REAL DEFAULT 0.0,
                    is_anomaly INTEGER DEFAULT 0,
                    action_taken TEXT,
                    latency_ms REAL DEFAULT 0.0,
                    is_simulated INTEGER DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    threat_score REAL NOT NULL,
                    event_id INTEGER,
                    process_id INTEGER,
                    process_guid TEXT,
                    image TEXT,
                    command_line TEXT,
                    parent_image TEXT,
                    sigma_rules_json TEXT,
                    mitre_tags_json TEXT,
                    shap_top3_json TEXT,
                    action_taken TEXT,
                    latency_ms REAL DEFAULT 0.0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS attack_chains (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    chain_id TEXT UNIQUE NOT NULL,
                    root_guid TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    event_count INTEGER NOT NULL,
                    mitre_tactics_json TEXT NOT NULL,
                    stages_json TEXT NOT NULL,
                    graph_json TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS forensic_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    snapshot_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    process_id INTEGER,
                    process_guid TEXT,
                    image TEXT,
                    command_line TEXT,
                    parent_image TEXT,
                    threat_score REAL NOT NULL,
                    sigma_rules_json TEXT NOT NULL,
                    mitre_tags_json TEXT NOT NULL,
                    shap_top3_json TEXT NOT NULL,
                    action_taken TEXT NOT NULL,
                    dry_run INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(id DESC);
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(id DESC);
                """
            )

    # ------------------------------------------------------------------
    # Inserts
    # ------------------------------------------------------------------

    def insert_event(self, event: TelemetryEvent, latency_ms: float = 0.0) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO events (
                    timestamp, event_id, event_type, process_id, process_guid,
                    image, command_line, parent_process_id, parent_image, user,
                    dest_ip, dest_port, protocol, target_process_id, target_image,
                    target_filename, query_name, threat_score, is_anomaly,
                    action_taken, latency_ms, is_simulated, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.timestamp,
                    event.event_id,
                    event.event_type,
                    event.process_id,
                    event.process_guid,
                    event.image,
                    event.command_line,
                    event.parent_process_id,
                    event.parent_image,
                    event.user,
                    event.dest_ip,
                    event.dest_port,
                    event.protocol,
                    event.target_process_id,
                    event.target_image,
                    event.target_filename,
                    event.query_name,
                    float(event.threat_score or 0.0),
                    1 if event.is_anomaly else 0,
                    event.action_taken,
                    float(latency_ms),
                    1 if event.is_simulated else 0,
                    _utc_now(),
                ),
            )
            return int(cur.lastrowid)

    def insert_alert(
        self,
        event: TelemetryEvent,
        sigma_matches: Optional[List[Any]] = None,
        shap_top3: Optional[List[Dict[str, Any]]] = None,
        latency_ms: float = 0.0,
    ) -> int:
        sigma_titles: List[str] = []
        mitre_tags: List[str] = []
        for m in sigma_matches or []:
            if hasattr(m, "title"):
                sigma_titles.append(m.title)
                mitre_tags.extend(getattr(m, "mitre_tags", []))
            elif isinstance(m, str):
                sigma_titles.append(m)

        # Deduplicate while preserving order
        mitre_unique = list(dict.fromkeys(mitre_tags))
        score = float(event.threat_score or 0.0)
        severity = score_to_severity(score)

        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    timestamp, severity, threat_score, event_id, process_id,
                    process_guid, image, command_line, parent_image,
                    sigma_rules_json, mitre_tags_json, shap_top3_json,
                    action_taken, latency_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.timestamp,
                    severity,
                    score,
                    event.event_id,
                    event.process_id,
                    event.process_guid,
                    event.image,
                    event.command_line,
                    event.parent_image or "",
                    json.dumps(sigma_titles),
                    json.dumps(mitre_unique),
                    json.dumps(shap_top3 or []),
                    event.action_taken,
                    float(latency_ms),
                    _utc_now(),
                ),
            )
            return int(cur.lastrowid)

    def insert_chain(self, chain_alert: Any, graph_json: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO attack_chains (
                    chain_id, root_guid, risk_score, event_count,
                    mitre_tactics_json, stages_json, graph_json,
                    timestamp, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    chain_alert.chain_id,
                    chain_alert.root_guid,
                    float(chain_alert.chain_risk_score),
                    int(chain_alert.event_count),
                    json.dumps(chain_alert.mitre_tactics),
                    json.dumps(chain_alert.stages),
                    graph_json,
                    _utc_now(),
                    _utc_now(),
                ),
            )

    def insert_snapshot(self, snapshot: Dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO forensic_snapshots (
                    snapshot_id, timestamp, process_id, process_guid,
                    image, command_line, parent_image, threat_score,
                    sigma_rules_json, mitre_tags_json, shap_top3_json,
                    action_taken, dry_run, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot["snapshot_id"],
                    snapshot["timestamp"],
                    int(snapshot.get("process_id") or 0),
                    snapshot.get("process_guid", ""),
                    snapshot.get("image", ""),
                    snapshot.get("command_line", ""),
                    snapshot.get("parent_image", ""),
                    float(snapshot.get("threat_score") or 0.0),
                    json.dumps(snapshot.get("sigma_rules", [])),
                    json.dumps(snapshot.get("mitre_tags", [])),
                    json.dumps(snapshot.get("shap_top3", [])),
                    snapshot.get("action_taken", "SIMULATED_CONTAINMENT"),
                    1 if snapshot.get("dry_run", True) else 0,
                    _utc_now(),
                ),
            )

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            d["sigma_rules"] = json.loads(d.pop("sigma_rules_json") or "[]")
            d["mitre_tags"] = json.loads(d.pop("mitre_tags_json") or "[]")
            d["shap_top3"] = json.loads(d.pop("shap_top3_json") or "[]")
            results.append(d)
        return results

    def get_recent_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def get_attack_chains(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM attack_chains ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            d["mitre_tactics"] = json.loads(d.pop("mitre_tactics_json") or "[]")
            d["stages"] = json.loads(d.pop("stages_json") or "[]")
            d["graph"] = json.loads(d.pop("graph_json") or "{}")
            results.append(d)
        return results

    def get_forensic_snapshots(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM forensic_snapshots ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            d["sigma_rules"] = json.loads(d.pop("sigma_rules_json") or "[]")
            d["mitre_tags"] = json.loads(d.pop("mitre_tags_json") or "[]")
            d["shap_top3"] = json.loads(d.pop("shap_top3_json") or "[]")
            d["dry_run"] = bool(d["dry_run"])
            results.append(d)
        return results

    def get_mitre_counts(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT mitre_tags_json FROM alerts").fetchall()
        for r in rows:
            tags = json.loads(r["mitre_tags_json"] or "[]")
            for tag in tags:
                if "t1" in tag.lower():
                    counts[tag] = counts.get(tag, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: kv[1], reverse=True))

    def get_kpis(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            threats_contained = conn.execute(
                "SELECT COUNT(*) FROM forensic_snapshots WHERE action_taken IN ('SIMULATED_CONTAINMENT', 'CONTAINED')"
            ).fetchone()[0]
            avg_lat = conn.execute(
                "SELECT COALESCE(AVG(latency_ms), 0.0) FROM events"
            ).fetchone()[0]
            chains_detected = conn.execute(
                "SELECT COUNT(*) FROM attack_chains"
            ).fetchone()[0]
            snapshots_captured = conn.execute(
                "SELECT COUNT(*) FROM forensic_snapshots"
            ).fetchone()[0]

            sev_rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
            ).fetchall()
            severity_counts = {r["severity"]: r["cnt"] for r in sev_rows}

        return {
            "total_events": int(total_events),
            "total_alerts": int(total_alerts),
            "threats_contained": int(threats_contained),
            "avg_latency_ms": round(float(avg_lat), 2),
            "chains_detected": int(chains_detected),
            "snapshots_captured": int(snapshots_captured),
            "severity_counts": severity_counts,
        }
