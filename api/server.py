"""
api/server.py
=============
FastAPI Backend + WebSocket Stream + Active Learning + Per-User Session Isolation.

- When a client sends X-Session-Id (or ?session_id= on /ws/alerts), it gets
  its own isolated SQLite DB (data/sessions/<sid>.db), ActiveLearner, and
  private WebSocket broadcast channel.
- When no session_id is provided (local CLI / pytest / single-user mode),
  it uses the default data/sentineledr.db.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import threading
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
from fastapi import FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from main import SentinelPipeline
from ml.active_learner import ActiveLearner
from telemetry.mock_generator import correlated_attack_chain, event_stream
from telemetry.psutil_watcher import stream_psutil_events
from telemetry.schema import TelemetryEvent, label_event

_MAX_CACHED_SESSIONS = 40


def _clean_session_id(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "", raw.strip())[:48]
    return cleaned or None


class ConnectionManager:
    """Thread-safe WebSocket connection registry with per-session routing."""

    def __init__(self) -> None:
        # List of (websocket, session_id_or_none)
        self._connections: List[Tuple[WebSocket, Optional[str]]] = []
        self._lock = threading.RLock()

    async def connect(self, websocket: WebSocket, session_id: Optional[str] = None) -> None:
        await websocket.accept()
        with self._lock:
            self._connections.append((websocket, session_id))

    def disconnect(self, websocket: WebSocket) -> None:
        with self._lock:
            self._connections = [
                (ws, sid) for ws, sid in self._connections if ws is not websocket
            ]

    def active_session_ids(self) -> List[Optional[str]]:
        with self._lock:
            return list(dict.fromkeys(sid for _, sid in self._connections))

    async def broadcast(
        self, message: Dict[str, Any], session_id: Optional[str] = None
    ) -> None:
        with self._lock:
            targets = [
                ws for ws, sid in self._connections
                if session_id is None or sid == session_id
            ]
        stale: List[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)
        if stale:
            with self._lock:
                self._connections = [
                    (ws, sid) for ws, sid in self._connections if ws not in stale
                ]


manager = ConnectionManager()

_PIPELINE: Optional[SentinelPipeline] = None
_ACTIVE_LEARNER: Optional[ActiveLearner] = None
_SESSION_PIPELINES: OrderedDict[str, SentinelPipeline] = OrderedDict()
_SESSION_LEARNERS: OrderedDict[str, ActiveLearner] = OrderedDict()
_SESSION_LOCK = threading.RLock()

_LAST_DETECTION_CACHE: Dict[str, Dict[str, Any]] = {}
_STOP_BG = threading.Event()
_BG_THREAD: Optional[threading.Thread] = None
_EVENT_LOOP: Optional[asyncio.AbstractEventLoop] = None


def _ensure_models_ready() -> None:
    """Auto-train Pipeline A & Pipeline B if binary weights (.joblib/.pt) are missing."""
    sysmon_dir = _PROJECT_ROOT / "ml" / "models" / "sysmon"
    sysmon_ready = (
        (sysmon_dir / "meta.json").exists()
        and (sysmon_dir / "scaler.joblib").exists()
        and (sysmon_dir / "isolation_forest.joblib").exists()
        and (sysmon_dir / "autoencoder.pt").exists()
    )
    if not sysmon_ready:
        from ml.train_sysmon_ensemble import train_sysmon_pipeline

        train_sysmon_pipeline(n_baseline=1000, epochs=40)

    malmem_dir = _PROJECT_ROOT / "ml" / "models" / "malmem"
    malmem_ready = (
        (malmem_dir / "meta.json").exists()
        and (malmem_dir / "scaler.joblib").exists()
        and (malmem_dir / "xgb_binary.joblib").exists()
        and (malmem_dir / "xgb_multiclass.joblib").exists()
        and (malmem_dir / "autoencoder.pt").exists()
    )
    if not malmem_ready:
        from ml.train_malmem_classifier import train_malmem_pipeline

        train_malmem_pipeline(ae_epochs=20)


def _seed_if_empty(p: SentinelPipeline) -> None:
    if p.db.get_kpis()["total_events"] == 0:
        # Seed only 3 clean starter events so the portal isn't empty on first load
        seed_events = [
            next(event_stream(n=1, attack_ratio=0.0, seed=42)),
            *correlated_attack_chain()[1:3],
        ]
        for ev in seed_events:
            out = p.process_event(ev)
            _cache_detection(ev.process_guid, out.get("detection", {}))


def get_pipeline(session_id: Optional[str] = None) -> SentinelPipeline:
    global _PIPELINE
    sid = _clean_session_id(session_id)
    dry_run = os.environ.get("SENTINELEDR_DRY_RUN", "1") != "0"

    if sid is None:
        if _PIPELINE is None:
            _ensure_models_ready()
            _PIPELINE = SentinelPipeline(dry_run=dry_run)
            _seed_if_empty(_PIPELINE)
        return _PIPELINE

    with _SESSION_LOCK:
        if sid in _SESSION_PIPELINES:
            _SESSION_PIPELINES.move_to_end(sid)
            return _SESSION_PIPELINES[sid]

        _ensure_models_ready()
        db_path = _PROJECT_ROOT / "data" / "sessions" / f"{sid}.db"
        p = SentinelPipeline(db_path=db_path, dry_run=dry_run)
        _seed_if_empty(p)
        _SESSION_PIPELINES[sid] = p
        while len(_SESSION_PIPELINES) > _MAX_CACHED_SESSIONS:
            _SESSION_PIPELINES.popitem(last=False)
        return p


def get_active_learner(session_id: Optional[str] = None) -> ActiveLearner:
    global _ACTIVE_LEARNER
    sid = _clean_session_id(session_id)
    if sid is None:
        if _ACTIVE_LEARNER is None:
            _ACTIVE_LEARNER = ActiveLearner()
        return _ACTIVE_LEARNER

    with _SESSION_LOCK:
        if sid in _SESSION_LEARNERS:
            _SESSION_LEARNERS.move_to_end(sid)
            return _SESSION_LEARNERS[sid]
        db_path = _PROJECT_ROOT / "data" / "sessions" / f"{sid}.db"
        al = ActiveLearner(db_path=db_path)
        _SESSION_LEARNERS[sid] = al
        while len(_SESSION_LEARNERS) > _MAX_CACHED_SESSIONS:
            _SESSION_LEARNERS.popitem(last=False)
        return al


def _cache_detection(guid: str, det: Dict[str, Any]) -> None:
    if guid and det:
        _LAST_DETECTION_CACHE[guid] = {
            "sigma_risk": det.get("sigma_risk", 0.0),
            "if_risk": det.get("if_risk", 0.0),
            "ae_risk": det.get("ae_risk", 0.0),
            "features": det.get("features", {}),
            "top_3_features": det.get("top_3_features", []),
            "latency_ms": det.get("latency_ms", 0.0),
        }


def _find_malmem_csv() -> Optional[Path]:
    full_csvs = sorted((_PROJECT_ROOT / "dataset").glob("*.csv"))
    if full_csvs:
        return full_csvs[0]
    cloud_sample = _PROJECT_ROOT / "data" / "malmem_cloud_sample.csv"
    if cloud_sample.exists():
        return cloud_sample
    return None


def _start_live_watcher(loop: asyncio.AbstractEventLoop) -> None:
    p = get_pipeline()
    for ev in stream_psutil_events(poll_interval=0.4, stop_event=_STOP_BG):
        if _STOP_BG.is_set():
            break
        out = p.process_event(ev)
        det = out.get("detection", {})
        _cache_detection(ev.process_guid, det)
        if out.get("alert_id") is not None or det.get("threat_score", 0.0) >= 20:
            payload = {
                "type": "new_alert",
                "scenario": "live_windows_task",
                "kpis": p.db.get_kpis(),
                "alerts": _enrich_alerts(p, p.db.get_recent_alerts(limit=30)),
                "events": p.db.get_recent_events(limit=60),
                "chains": p.db.get_attack_chains(limit=15),
            }
            asyncio.run_coroutine_threadsafe(manager.broadcast(payload), loop)


def _start_cloud_stream(loop: Optional[asyncio.AbstractEventLoop] = None) -> None:
    """Autonomous per-session telemetry streamer for deployed/cloud environments."""
    gen = event_stream(n=None, attack_ratio=0.35)
    while not _STOP_BG.is_set():
        time.sleep(6.0)
        if _STOP_BG.is_set():
            break
        active_sids = manager.active_session_ids()
        if not active_sids:
            continue
        target_loop = loop or _EVENT_LOOP
        if target_loop is None:
            continue
        for sid in active_sids:
            p = get_pipeline(sid)
            ev = next(gen)
            out = p.process_event(ev)
            _cache_detection(ev.process_guid, out.get("detection", {}))
            payload = {
                "type": "new_alert",
                "scenario": "autonomous_stream",
                "kpis": p.db.get_kpis(),
                "alerts": _enrich_alerts(p, p.db.get_recent_alerts(limit=30)),
                "events": p.db.get_recent_events(limit=60),
                "chains": p.db.get_attack_chains(limit=15),
            }
            asyncio.run_coroutine_threadsafe(
                manager.broadcast(payload, session_id=sid), target_loop
            )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _BG_THREAD
    _STOP_BG.clear()
    loop = asyncio.get_running_loop()
    if os.environ.get("SENTINELEDR_LIVE_WATCH", "0") == "1":
        _BG_THREAD = threading.Thread(
            target=_start_live_watcher, args=(loop,), daemon=True
        )
        _BG_THREAD.start()
    elif os.environ.get("SENTINELEDR_AUTO_STREAM", "0") == "1":
        _BG_THREAD = threading.Thread(
            target=_start_cloud_stream, args=(loop,), daemon=True
        )
        _BG_THREAD.start()
    yield
    _STOP_BG.set()


app = FastAPI(
    title="SentinelEDR SOC API",
    version="4.3.0",
    description="Behavioral Process Integrity Guard & Real-Time Anomaly Engine",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _enrich_alerts(p: SentinelPipeline, alerts_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    chains = p.db.get_attack_chains(limit=50)
    guid_to_chain: Dict[str, str] = {}
    for c in chains:
        for n in c.get("graph", {}).get("nodes", []):
            nid = n.get("id")
            if nid:
                guid_to_chain[nid] = c["chain_id"]

    snaps = p.db.get_forensic_snapshots(limit=100)
    guid_to_snap: Dict[str, Dict[str, Any]] = {}
    for s in snaps:
        g = s.get("process_guid")
        if g and g not in guid_to_snap:
            guid_to_snap[g] = s

    enriched = []
    for a in alerts_rows:
        row = dict(a)
        guid = row.get("process_guid") or ""
        row["chain_id"] = guid_to_chain.get(guid)
        row["snapshot"] = guid_to_snap.get(guid)
        cached = _LAST_DETECTION_CACHE.get(guid)
        if cached:
            row["detection_detail"] = cached
        enriched.append(row)
    return enriched


class MemoryClassifyRequest(BaseModel):
    features: Optional[Dict[str, float]] = None
    sample_index: Optional[int] = None


class FeedbackRequest(BaseModel):
    alert_id: Optional[int] = None
    process_guid: str = ""
    label: str
    threat_score: float = 0.0
    features: Optional[Dict[str, float]] = None


class IngestEventRequest(BaseModel):
    timestamp: Optional[str] = None
    event_id: int = 1
    event_type: Optional[str] = None
    process_id: int = 0
    process_guid: str = ""
    image: str = ""
    command_line: str = ""
    parent_process_id: Optional[int] = None
    parent_image: Optional[str] = None
    user: str = ""
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    protocol: Optional[str] = None


class AgentAckRequest(BaseModel):
    process_guid: str
    action_taken: str


@app.websocket("/ws/alerts")
async def websocket_alerts(
    websocket: WebSocket,
    session_id: Optional[str] = Query(default=None),
) -> None:
    global _EVENT_LOOP
    _EVENT_LOOP = asyncio.get_running_loop()
    sid = _clean_session_id(session_id)
    await manager.connect(websocket, session_id=sid)
    try:
        p = get_pipeline(sid)
        init_payload = {
            "type": "init",
            "kpis": p.db.get_kpis(),
            "alerts": _enrich_alerts(p, p.db.get_recent_alerts(limit=30)),
            "events": p.db.get_recent_events(limit=60),
            "chains": p.db.get_attack_chains(limit=15),
        }
        await websocket.send_json(init_payload)
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
    except Exception:
        manager.disconnect(websocket)


@app.get("/api/v1/health")
def health(x_session_id: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    p = get_pipeline(x_session_id)
    return {
        "status": "ok",
        "dry_run": p.responder.dry_run,
        "live_watch": os.environ.get("SENTINELEDR_LIVE_WATCH", "0") == "1",
        "auto_stream": os.environ.get("SENTINELEDR_AUTO_STREAM", "0") == "1",
        "sigma_rules": p.detector.sigma_engine.rule_count(),
        "pipeline_b_loaded": p.detector.xgb_bin is not None,
    }


@app.get("/api/v1/kpis")
def kpis(x_session_id: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    return get_pipeline(x_session_id).db.get_kpis()


@app.get("/api/v1/events")
def recent_events(
    limit: int = Query(default=100, ge=1, le=500),
    x_session_id: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    rows = get_pipeline(x_session_id).db.get_recent_events(limit=limit)
    return {"count": len(rows), "events": rows}


@app.get("/api/v1/alerts")
def alerts(
    limit: int = Query(default=50, ge=1, le=500),
    x_session_id: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    p = get_pipeline(x_session_id)
    rows = _enrich_alerts(p, p.db.get_recent_alerts(limit=limit))
    return {"count": len(rows), "alerts": rows}


@app.get("/api/v1/attack-chains")
def attack_chains(
    limit: int = Query(default=20, ge=1, le=100),
    x_session_id: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    rows = get_pipeline(x_session_id).db.get_attack_chains(limit=limit)
    return {"count": len(rows), "chains": rows}


@app.get("/api/v1/snapshots")
def snapshots(
    limit: int = Query(default=30, ge=1, le=200),
    x_session_id: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    rows = get_pipeline(x_session_id).db.get_forensic_snapshots(limit=limit)
    return {"count": len(rows), "snapshots": rows}


@app.get("/api/v1/mitre-coverage")
def mitre_coverage(x_session_id: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    counts = get_pipeline(x_session_id).db.get_mitre_counts()
    return {"techniques": counts, "total_unique": len(counts)}


@app.get("/api/v1/benchmarks")
def benchmarks() -> Dict[str, Any]:
    logs_dir = _PROJECT_ROOT / "logs"
    bench_path = logs_dir / "benchmark_metrics.json"
    malmem_path = logs_dir / "malmem_metrics.json"

    bench_data = {}
    malmem_data = {}
    if bench_path.exists():
        with open(bench_path, "r", encoding="utf-8") as fh:
            bench_data = json.load(fh)
    if malmem_path.exists():
        with open(malmem_path, "r", encoding="utf-8") as fh:
            malmem_data = json.load(fh)

    return {"pipeline_a": bench_data, "pipeline_b": malmem_data}


@app.post("/api/v1/simulate/{scenario}")
async def simulate(
    scenario: str,
    x_session_id: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    sid = _clean_session_id(x_session_id)
    p = get_pipeline(sid)
    try:
        out = p.run_scenario(scenario)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    for r in out.get("results", []):
        ev = r.get("event", {})
        det = r.get("detection", {})
        _cache_detection(ev.get("process_guid", ""), det)

    await manager.broadcast(
        {
            "type": "new_alert",
            "scenario": scenario,
            "kpis": p.db.get_kpis(),
            "alerts": _enrich_alerts(p, p.db.get_recent_alerts(limit=30)),
            "events": p.db.get_recent_events(limit=60),
            "chains": p.db.get_attack_chains(limit=15),
        },
        session_id=sid,
    )
    return out


@app.post("/api/v1/memory-classify")
async def memory_classify(
    payload: Optional[MemoryClassifyRequest] = None,
    x_session_id: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    sid = _clean_session_id(x_session_id)
    p = get_pipeline(sid)
    ground_truth: Optional[Dict[str, str]] = None

    if payload is not None and payload.features:
        feature_dict = payload.features
    else:
        csv_path = _find_malmem_csv()
        if csv_path is None:
            raise HTTPException(status_code=404, detail="No CIC-MalMem-2022 CSV found in dataset/ or data/")
        df = pd.read_csv(csv_path)
        if payload is not None and payload.sample_index is not None:
            idx = max(0, min(payload.sample_index, len(df) - 1))
            row = df.iloc[idx]
        else:
            row = df.sample(n=1).iloc[0]

        ground_truth = {
            "class": str(row.get("Class", "Unknown")),
            "category": str(row.get("Category", "Unknown")),
        }
        feature_cols = p.detector.malmem_meta["feature_names"]
        feature_dict = {col: float(row[col]) for col in feature_cols if col in row}

    prediction = p.detector.classify_memory_snapshot(feature_dict)
    result = {
        "prediction": prediction,
        "ground_truth": ground_truth,
    }

    await manager.broadcast(
        {
            "type": "memory_verdict",
            "result": result,
        },
        session_id=sid,
    )
    return result


# ---------------------------------------------------------------------------
# Active Learning Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/v1/active-learning/status")
def active_learning_status(x_session_id: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    return get_active_learner(x_session_id).get_status()


@app.post("/api/v1/feedback")
def submit_feedback(
    payload: FeedbackRequest,
    x_session_id: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    p = get_pipeline(x_session_id)
    al = get_active_learner(x_session_id)
    features = payload.features
    if not features and payload.process_guid in _LAST_DETECTION_CACHE:
        features = _LAST_DETECTION_CACHE[payload.process_guid].get("features")
    try:
        return al.record_feedback(
            alert_id=payload.alert_id,
            process_guid=payload.process_guid,
            label=payload.label,
            feature_vector=features,
            threat_score=payload.threat_score,
            detector=p.detector,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/active-learning/retrain")
def retrain_active_learning(x_session_id: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    p = get_pipeline(x_session_id)
    al = get_active_learner(x_session_id)
    return al.retrain(p.detector)


# ---------------------------------------------------------------------------
# Remote Windows Endpoint Agent Endpoints
# ---------------------------------------------------------------------------

@app.post("/api/v1/ingest")
async def ingest_remote_event(
    payload: IngestEventRequest,
    x_session_id: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    sid = _clean_session_id(x_session_id)
    p = get_pipeline(sid)
    ev = TelemetryEvent(
        timestamp=payload.timestamp or "",
        event_id=payload.event_id,
        event_type=payload.event_type or label_event(payload.event_id),
        process_id=payload.process_id,
        process_guid=payload.process_guid,
        image=payload.image,
        command_line=payload.command_line,
        parent_process_id=payload.parent_process_id,
        parent_image=payload.parent_image,
        user=payload.user,
        dest_ip=payload.dest_ip,
        dest_port=payload.dest_port,
        protocol=payload.protocol,
        is_simulated=False,
    )
    if not ev.timestamp:
        from datetime import datetime, timezone
        ev.timestamp = datetime.now(timezone.utc).isoformat()

    out = p.process_event(ev)
    det = out.get("detection", {})
    _cache_detection(ev.process_guid, det)
    score = float(det.get("threat_score", 0.0))
    should_terminate = score >= 80.0 and not p.responder.is_allowlisted(ev.image)

    await manager.broadcast(
        {
            "type": "new_alert",
            "scenario": "remote_agent",
            "kpis": p.db.get_kpis(),
            "alerts": _enrich_alerts(p, p.db.get_recent_alerts(limit=30)),
            "events": p.db.get_recent_events(limit=60),
            "chains": p.db.get_attack_chains(limit=15),
        },
        session_id=sid,
    )
    return {
        "threat_score": score,
        "is_anomaly": bool(det.get("is_anomaly", False)),
        "terminate": should_terminate,
        "process_id": ev.process_id,
    }


@app.post("/api/v1/agent-ack")
async def agent_ack(
    payload: AgentAckRequest,
    x_session_id: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    sid = _clean_session_id(x_session_id)
    p = get_pipeline(sid)
    with p.db._lock, p.db._connect() as conn:
        conn.execute(
            "UPDATE alerts SET action_taken=? WHERE process_guid=?",
            (payload.action_taken, payload.process_guid),
        )
        conn.execute(
            "UPDATE events SET action_taken=? WHERE process_guid=?",
            (payload.action_taken, payload.process_guid),
        )
        conn.execute(
            "UPDATE forensic_snapshots SET action_taken=? WHERE process_guid=?",
            (payload.action_taken, payload.process_guid),
        )

    await manager.broadcast(
        {
            "type": "new_alert",
            "scenario": "agent_ack",
            "kpis": p.db.get_kpis(),
            "alerts": _enrich_alerts(p, p.db.get_recent_alerts(limit=30)),
            "events": p.db.get_recent_events(limit=60),
            "chains": p.db.get_attack_chains(limit=15),
        },
        session_id=sid,
    )
    return {"status": "updated", "action_taken": payload.action_taken}


_GITHUB_AGENT_URL = (
    "https://github.com/Swastik-Sharma-web/SentinelEDR/raw/agent-binary/agent/dist/SentinelAgent.exe"
)


@app.get("/api/v1/download-agent")
def download_agent():
    exe_path = _PROJECT_ROOT / "agent" / "dist" / "SentinelAgent.exe"
    if exe_path.exists():
        return FileResponse(
            path=str(exe_path),
            media_type="application/octet-stream",
            filename="SentinelAgent.exe",
        )
    return RedirectResponse(url=_GITHUB_AGENT_URL)


# ---------------------------------------------------------------------------
# Static SPA Serving (compiled React app in frontend/dist)
# ---------------------------------------------------------------------------
_FRONTEND_DIST = _PROJECT_ROOT / "frontend" / "dist"
if (_FRONTEND_DIST / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(_FRONTEND_DIST / "assets")), name="assets")


@app.get("/{full_path:path}")
def serve_spa(full_path: str):
    if full_path.startswith("api/") or full_path.startswith("ws/"):
        raise HTTPException(status_code=404, detail="Not found")
    if _FRONTEND_DIST.exists():
        candidate = _FRONTEND_DIST / full_path
        if full_path and candidate.is_file():
            return FileResponse(str(candidate))
        index_file = _FRONTEND_DIST / "index.html"
        if index_file.exists():
            return FileResponse(str(index_file))
    raise HTTPException(status_code=404, detail="Frontend build not found. Run `npm run build` in frontend/.")
