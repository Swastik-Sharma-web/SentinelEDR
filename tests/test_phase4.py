"""
tests/test_phase4.py
====================
Pytest suite for SentinelEDR Phase 4:
  1. SQLite WAL persistence & KPI/MITRE queries.
  2. ActiveResponder allowlist protection & DRY_RUN enforcement.
  3. FastAPI endpoints via TestClient (/health, /kpis, /alerts,
     /attack-chains, /mitre-coverage, /benchmarks,
     /simulate/macro_powershell_c2, /memory-classify).
  4. End-to-end main.py --mode mock --events 30 --dry-run execution.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from api.server import app
from defense.responder import CRITICAL_OS_ALLOWLIST, ActiveResponder
from storage.database import ForensicDatabase
from telemetry.mock_generator import _make_c2_beacon_attack
from telemetry.schema import TelemetryEvent, label_event


def test_sqlite_wal_persistence(tmp_path: Path) -> None:
    db_file = tmp_path / "test_vault.db"
    db = ForensicDatabase(db_path=db_file)

    ev = _make_c2_beacon_attack()
    ev.threat_score = 92.5
    ev.is_anomaly = True
    ev.action_taken = "SIMULATED_CONTAINMENT"

    db.insert_event(ev, latency_ms=2.4)
    db.insert_alert(
        ev,
        sigma_matches=[],
        shap_top3=[{"feature": "uncommon_port_flag", "impact_pct": 65.0, "shap_value": -0.2}],
        latency_ms=2.4,
    )
    db.insert_snapshot(
        {
            "snapshot_id": "snap-001",
            "timestamp": ev.timestamp,
            "process_id": ev.process_id,
            "process_guid": ev.process_guid,
            "image": ev.image,
            "command_line": ev.command_line,
            "parent_image": "",
            "threat_score": 92.5,
            "sigma_rules": ["Non-Network Binary Opening External TCP Socket"],
            "mitre_tags": ["attack.t1071"],
            "shap_top3": [],
            "action_taken": "SIMULATED_CONTAINMENT",
            "dry_run": True,
        }
    )

    kpis = db.get_kpis()
    assert kpis["total_events"] == 1
    assert kpis["total_alerts"] == 1
    assert kpis["threats_contained"] == 1
    alerts = db.get_recent_alerts(limit=10)
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "CRITICAL"


def test_active_responder_allowlist_and_dry_run(tmp_path: Path) -> None:
    db = ForensicDatabase(db_path=tmp_path / "resp.db")
    # Even if dry_run=False is passed, allowlisted binaries must NEVER be terminated
    responder = ActiveResponder(dry_run=False, containment_threshold=80.0, db=db)

    for protected in ("svchost.exe", "explorer.exe", "lsass.exe", "python.exe", "Code.exe"):
        assert responder.is_allowlisted(rf"C:\Windows\System32\{protected}")
        ev = TelemetryEvent(
            event_id=1,
            event_type=label_event(1),
            process_id=999999,
            process_guid="{TEST-GUID}",
            image=rf"C:\Windows\System32\{protected}",
            command_line=protected,
            is_simulated=False,
        )
        res = responder.respond(ev, {"threat_score": 95.0, "top_3_features": []})
        assert res["contained"] is False
        assert res["action_taken"] == "ALLOWLIST_PROTECTED"

    # Default DRY_RUN=True on non-allowlisted simulated attack
    dry_responder = ActiveResponder(dry_run=True, containment_threshold=80.0, db=db)
    atk = _make_c2_beacon_attack()
    res_atk = dry_responder.respond(atk, {"threat_score": 90.0, "top_3_features": []})
    assert res_atk["contained"] is True
    assert res_atk["action_taken"] == "SIMULATED_CONTAINMENT"
    assert atk.action_taken == "SIMULATED_CONTAINMENT"
    assert "system" in CRITICAL_OS_ALLOWLIST


def test_fastapi_endpoints() -> None:
    client = TestClient(app)

    r_health = client.get("/api/v1/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"
    assert r_health.json()["dry_run"] is True

    r_sim = client.post("/api/v1/simulate/macro_powershell_c2")
    assert r_sim.status_code == 200
    sim_data = r_sim.json()
    assert sim_data["events_processed"] >= 7
    assert sim_data["alerts_created"] >= 1

    r_kpis = client.get("/api/v1/kpis")
    assert r_kpis.status_code == 200
    assert r_kpis.json()["total_events"] >= 7

    r_alerts = client.get("/api/v1/alerts?limit=20")
    assert r_alerts.status_code == 200
    assert r_alerts.json()["count"] >= 1

    r_chains = client.get("/api/v1/attack-chains")
    assert r_chains.status_code == 200

    r_mitre = client.get("/api/v1/mitre-coverage")
    assert r_mitre.status_code == 200

    r_bench = client.get("/api/v1/benchmarks")
    assert r_bench.status_code == 200
    assert "pipeline_a" in r_bench.json()

    r_mem = client.post("/api/v1/memory-classify", json={"sample_index": 0})
    assert r_mem.status_code == 200
    mem_json = r_mem.json()
    assert "prediction" in mem_json
    assert mem_json["prediction"]["predicted_family"] in {"Benign", "Ransomware", "Spyware", "Trojan"}


def test_main_cli_mock_dry_run() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            str(_PROJECT_ROOT / "main.py"),
            "--mode",
            "mock",
            "--events",
            "30",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"CLI failed: {proc.stderr}"
    assert "[SentinelEDR] Done!" in proc.stdout


def test_websocket_alerts_stream_and_spa_root() -> None:
    client = TestClient(app)

    # Verify compiled React SPA is served at root
    r_root = client.get("/")
    assert r_root.status_code == 200
    assert "SentinelEDR" in r_root.text

    # Verify /ws/alerts sends init and broadcasts new_alert on simulate
    with client.websocket_connect("/ws/alerts") as ws:
        init_msg = ws.receive_json()
        assert init_msg["type"] == "init"
        assert "kpis" in init_msg
        assert "alerts" in init_msg

        r_sim = client.post("/api/v1/simulate/process_injection")
        assert r_sim.status_code == 200

        broadcast_msg = ws.receive_json()
        assert broadcast_msg["type"] == "new_alert"
        assert broadcast_msg["scenario"] == "process_injection"
        assert len(broadcast_msg["alerts"]) >= 1


def test_active_learning_feedback_and_retrain() -> None:
    client = TestClient(app)

    r_status = client.get("/api/v1/active-learning/status")
    assert r_status.status_code == 200
    assert "model_version" in r_status.json()

    r_fb = client.post(
        "/api/v1/feedback",
        json={
            "alert_id": 1,
            "process_guid": "{TEST-AL-GUID}",
            "label": "benign",
            "threat_score": 45.0,
        },
    )
    assert r_fb.status_code == 200
    assert r_fb.json()["false_alarms_corrected"] >= 1

    r_retrain = client.post("/api/v1/active-learning/retrain")
    assert r_retrain.status_code == 200
    assert r_retrain.json()["retrained"] is True
    assert r_retrain.json()["training_samples"] >= 1000


def test_per_user_session_isolation() -> None:
    client = TestClient(app)
    h_a = {"X-Session-Id": "test-user-alpha-01"}
    h_b = {"X-Session-Id": "test-user-beta-02"}

    # Simulate an attack ONLY in User A's session
    r_sim = client.post("/api/v1/simulate/ransomware_burst", headers=h_a)
    assert r_sim.status_code == 200

    # User A's KPIs should be higher than User B's fresh seeded KPIs
    kpi_a = client.get("/api/v1/kpis", headers=h_a).json()["total_events"]
    kpi_b = client.get("/api/v1/kpis", headers=h_b).json()["total_events"]
    assert kpi_a > kpi_b

    # Active learning feedback in User A must not appear in User B
    client.post(
        "/api/v1/feedback",
        headers=h_a,
        json={"alert_id": 1, "process_guid": "{SESS-A}", "label": "benign", "threat_score": 50.0},
    )
    al_a = client.get("/api/v1/active-learning/status", headers=h_a).json()
    al_b = client.get("/api/v1/active-learning/status", headers=h_b).json()
    assert al_a["total_feedback"] >= 1
    assert al_b["total_feedback"] == 0


def test_remote_agent_ingest_ack_and_download() -> None:
    client = TestClient(app)
    headers = {"X-Session-Id": "test-agent-session-99"}

    r_ing = client.post(
        "/api/v1/ingest",
        headers=headers,
        json={
            "event_id": 1,
            "process_id": 44444,
            "process_guid": "{AGENT-44444-1}",
            "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "command_line": "powershell.exe -NoP -W Hidden -EncodedCommand UwB0AGEAcgB0AC0AUwBsAGUAZQBwACAAMwAwAA==",
            "parent_image": r"C:\Windows\System32\cmd.exe",
        },
    )
    assert r_ing.status_code == 200
    data = r_ing.json()
    assert data["threat_score"] >= 80.0
    assert data["terminate"] is True

    r_ack = client.post(
        "/api/v1/agent-ack",
        headers=headers,
        json={"process_guid": "{AGENT-44444-1}", "action_taken": "CONTAINED"},
    )
    assert r_ack.status_code == 200
    assert r_ack.json()["action_taken"] == "CONTAINED"

    r_dl = client.get("/api/v1/download-agent", follow_redirects=False)
    assert r_dl.status_code in (200, 307)
    if r_dl.status_code == 200:
        assert len(r_dl.content) > 1000000
    else:
        assert "SentinelAgent.exe" in r_dl.headers.get("location", "")
