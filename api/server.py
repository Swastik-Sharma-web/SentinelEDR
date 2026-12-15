"""
api/server.py
=============
FastAPI Backend + WebSocket Stream + Active Learning + SPA Serving for SentinelEDR.

Works identically on local Windows laptops AND deployed cloud servers (Docker/Render/Railway):
  - Auto-trains Pipeline A if models are missing on a fresh deploy.
  - Auto-seeds SQLite DB with realistic events if empty on startup.
  - Supports SENTINELEDR_LIVE_WATCH=1 (live psutil Windows tasks) OR
    SENTINELEDR_AUTO_STREAM=1 (autonomous real-data telemetry stream for cloud/remote demos).
  - Exposes Human-in-the-Loop Active Learning endpoints (/feedback, /active-learning/*).
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from main import SentinelPipeline
from ml.active_learner import ActiveLearner
from telemetry.mock_generator import correlated_attack_chain, event_stream
from telemetry.psutil_watcher import stream_psutil_events


class ConnectionManager:
    """Thread-safe WebSocket connection registry and broadcaster."""

    def __init__(self) -> None:
        self._connections: List[WebSocket] = []
        self._lock = threading.RLock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        with self._lock:
            self._connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        with self._lock:
            if websocket in self._connections:
                self._connections.remove(websocket)

    async def broadcast(self, message: Dict[str, Any]) -> None:
        with self._lock:
            targets = list(self._connections)
        stale: List[WebSocket] = []
        for ws in targets:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)
        if stale:
            with self._lock:
                for ws in stale:
                    if ws in self._connections:
                        self._connections.remove(ws)


manager = ConnectionManager()

_PIPELINE: Optional[SentinelPipeline] = None
_ACTIVE_LEARNER: Optional[ActiveLearner] = None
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


def get_pipeline() -> SentinelPipeline:
    global _PIPELINE
    if _PIPELINE is None:
        _ensure_models_ready()
        dry_run = os.environ.get("SENTINELEDR_DRY_RUN", "1") != "0"
        _PIPELINE = SentinelPipeline(dry_run=dry_run)
        # Auto-seed fresh deployments so any remote visitor sees rich live data immediately
        if _PIPELINE.db.get_kpis()["total_events"] == 0:
            seed_events = correlated_attack_chain() + list(
                event_stream(n=25, attack_ratio=0.35, seed=42)
            )
            for ev in seed_events:
                out = _PIPELINE.process_event(ev)
                _cache_detection(ev.process_guid, out.get("detection", {}))
    return _PIPELINE


def get_active_learner() -> ActiveLearner:
    global _ACTIVE_LEARNER
    if _ACTIVE_LEARNER is None:
        _ACTIVE_LEARNER = ActiveLearner()
    return _ACTIVE_LEARNER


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
    """Use full dataset if present locally, otherwise use cloud real-data sample."""
    full_csvs = sorted((_PROJECT_ROOT / "dataset").glob("*.csv"))
    if full_csvs:
        return full_csvs[0]
    cloud_sample = _PROJECT_ROOT / "data" / "malmem_cloud_sample.csv"
    if cloud_sample.exists():
        return cloud_sample
    return None


def _start_live_watcher(loop: asyncio.AbstractEventLoop) -> None:
    """Background daemon that watches real Windows tasks via psutil."""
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
    """Autonomous real-telemetry streamer for deployed/cloud environments."""
    p = get_pipeline()
    gen = event_stream(n=None, attack_ratio=0.35)
    while not _STOP_BG.is_set():
        time.sleep(6.0)
        if _STOP_BG.is_set():
            break
        ev = next(gen)
        out = p.process_event(ev)
        _cache_detection(ev.process_guid, out.get("detection", {}))
        target_loop = loop or _EVENT_LOOP
        if target_loop is not None:
            payload = {
                "type": "new_alert",
                "scenario": "autonomous_stream",
                "kpis": p.db.get_kpis(),
                "alerts": _enrich_alerts(p, p.db.get_recent_alerts(limit=30)),
                "events": p.db.get_recent_events(limit=60),
                "chains": p.db.get_attack_chains(limit=15),
            }
            asyncio.run_coroutine_threadsafe(manager.broadcast(payload), target_loop)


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
    version="4.2.0",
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
    label: str  # "benign" | "malicious"
    threat_score: float = 0.0
    features: Optional[Dict[str, float]] = None


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket) -> None:
    global _EVENT_LOOP
    _EVENT_LOOP = asyncio.get_running_loop()
    await manager.connect(websocket)
    try:
        p = get_pipeline()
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
def health() -> Dict[str, Any]:
    p = get_pipeline()
    return {
        "status": "ok",
        "dry_run": p.responder.dry_run,
        "live_watch": os.environ.get("SENTINELEDR_LIVE_WATCH", "0") == "1",
        "auto_stream": os.environ.get("SENTINELEDR_AUTO_STREAM", "0") == "1",
        "sigma_rules": p.detector.sigma_engine.rule_count(),
        "pipeline_b_loaded": p.detector.xgb_bin is not None,
    }


@app.get("/api/v1/kpis")
def kpis() -> Dict[str, Any]:
    return get_pipeline().db.get_kpis()


@app.get("/api/v1/events")
def recent_events(limit: int = Query(default=100, ge=1, le=500)) -> Dict[str, Any]:
    rows = get_pipeline().db.get_recent_events(limit=limit)
    return {"count": len(rows), "events": rows}


@app.get("/api/v1/alerts")
def alerts(limit: int = Query(default=50, ge=1, le=500)) -> Dict[str, Any]:
    p = get_pipeline()
    rows = _enrich_alerts(p, p.db.get_recent_alerts(limit=limit))
    return {"count": len(rows), "alerts": rows}


@app.get("/api/v1/attack-chains")
def attack_chains(limit: int = Query(default=20, ge=1, le=100)) -> Dict[str, Any]:
    rows = get_pipeline().db.get_attack_chains(limit=limit)
    return {"count": len(rows), "chains": rows}


@app.get("/api/v1/snapshots")
def snapshots(limit: int = Query(default=30, ge=1, le=200)) -> Dict[str, Any]:
    rows = get_pipeline().db.get_forensic_snapshots(limit=limit)
    return {"count": len(rows), "snapshots": rows}


@app.get("/api/v1/mitre-coverage")
def mitre_coverage() -> Dict[str, Any]:
    counts = get_pipeline().db.get_mitre_counts()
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
async def simulate(scenario: str) -> Dict[str, Any]:
    p = get_pipeline()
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
        }
    )
    return out


@app.post("/api/v1/memory-classify")
async def memory_classify(payload: Optional[MemoryClassifyRequest] = None) -> Dict[str, Any]:
    p = get_pipeline()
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
        }
    )
    return result


# ---------------------------------------------------------------------------
# Active Learning Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/v1/active-learning/status")
def active_learning_status() -> Dict[str, Any]:
    return get_active_learner().get_status()


@app.post("/api/v1/feedback")
def submit_feedback(payload: FeedbackRequest) -> Dict[str, Any]:
    p = get_pipeline()
    al = get_active_learner()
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
def retrain_active_learning() -> Dict[str, Any]:
    p = get_pipeline()
    al = get_active_learner()
    return al.retrain(p.detector)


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
