"""
main.py
=======
SentinelEDR End-to-End Pipeline Orchestrator & CLI Entry Point.

Connects:
  Telemetry Stream (Mock or Live Sysmon)
    -> HybridThreatDetector (Sigma + IsolationForest + PyTorch AE + SHAP)
    -> AttackChainCorrelator (NetworkX DiGraph)
    -> ActiveResponder (DRY_RUN by default + Critical OS Allowlist)
    -> ForensicDatabase (SQLite WAL)

Usage:
  python main.py --mode mock --events 50 --dry-run
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

_PROJECT_ROOT = Path(__file__).resolve().parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from defense.responder import ActiveResponder
from detection.correlator import AttackChainCorrelator
from ml.detector import HybridThreatDetector
from storage.database import ForensicDatabase
from telemetry.mock_generator import (
    _make_benign_process_create,
    _make_c2_beacon_attack,
    _make_macro_spawn_attack,
    _make_ransomware_burst,
    _make_remote_thread_attack,
    correlated_attack_chain,
    event_stream,
)
from telemetry.schema import TelemetryEvent


class SentinelPipeline:
    """Thread-safe orchestrator shared by CLI (main.py), FastAPI, and Streamlit."""

    def __init__(
        self,
        db_path: str | Path = _PROJECT_ROOT / "data" / "sentineledr.db",
        dry_run: bool = True,
    ) -> None:
        self.db = ForensicDatabase(db_path=db_path)
        self.detector = HybridThreatDetector()
        self.correlator = AttackChainCorrelator(window_minutes=15, min_techniques=2)
        self.responder = ActiveResponder(dry_run=dry_run, containment_threshold=80.0, db=self.db)

    def process_event(self, event: TelemetryEvent) -> Dict[str, Any]:
        """Run a single TelemetryEvent through detection, correlation, containment, and storage."""
        sigma_matches = self.detector.sigma_engine.evaluate(event)
        det_res = self.detector.score_event(event)
        resp_res = self.responder.respond(event, det_res, sigma_matches=sigma_matches)

        # Persist event
        self.db.insert_event(event, latency_ms=det_res["latency_ms"])

        # Persist alert if anomalous or Sigma matched
        alert_id: Optional[int] = None
        if det_res["is_anomaly"] or sigma_matches:
            alert_id = self.db.insert_alert(
                event=event,
                sigma_matches=sigma_matches,
                shap_top3=det_res["top_3_features"],
                latency_ms=det_res["latency_ms"],
            )

        # Correlate into multi-stage attack graph
        chains = self.correlator.ingest(event, sigma_matches, det_res["features"])
        chain_dicts: List[Dict[str, Any]] = []
        for chain in chains:
            graph_json = self.correlator.export_chain_graph(chain.root_guid)
            self.db.insert_chain(chain, graph_json)
            chain_dicts.append(chain.to_dict())

        return {
            "event": event.to_dict(),
            "detection": det_res,
            "containment": {
                "contained": resp_res["contained"],
                "action_taken": resp_res["action_taken"],
                "reason": resp_res["reason"],
                "snapshot_id": resp_res["snapshot"]["snapshot_id"] if resp_res["snapshot"] else None,
            },
            "alert_id": alert_id,
            "chains_triggered": chain_dicts,
        }

    def run_scenario(self, scenario: str) -> Dict[str, Any]:
        """Execute a named Purple-Team simulation scenario through the full pipeline."""
        scenario_key = scenario.strip().lower()
        if scenario_key == "macro_powershell_c2":
            events = correlated_attack_chain()
        elif scenario_key == "ransomware_burst":
            events = _make_ransomware_burst()
        elif scenario_key == "process_injection":
            events = [_make_remote_thread_attack(), _make_c2_beacon_attack()]
        elif scenario_key == "benign_noise":
            events = [_make_benign_process_create() for _ in range(5)]
        else:
            raise ValueError(
                f"Unknown scenario '{scenario}'. Valid: macro_powershell_c2, "
                "ransomware_burst, process_injection, benign_noise"
            )

        results = [self.process_event(ev) for ev in events]
        alerts_created = sum(1 for r in results if r["alert_id"] is not None)
        contained_count = sum(1 for r in results if r["containment"]["contained"])
        chains_count = sum(len(r["chains_triggered"]) for r in results)

        return {
            "scenario": scenario_key,
            "events_processed": len(results),
            "alerts_created": alerts_created,
            "contained_count": contained_count,
            "chains_triggered": chains_count,
            "results": results,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelEDR Pipeline Orchestrator")
    parser.add_argument("--mode", choices=["mock", "live"], default="mock")
    parser.add_argument("--events", type=int, default=50, help="Number of mock events")
    parser.add_argument("--attack-ratio", type=float, default=0.30)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--dry-run", action="store_true", default=True, help="Enforce DRY_RUN containment (default True)")
    args = parser.parse_args()

    # Safety: force dry_run=True in mock mode
    dry_run = True if args.mode == "mock" else bool(args.dry_run)
    pipeline = SentinelPipeline(dry_run=dry_run)

    if args.mode == "mock":
        print(f"[SentinelEDR] Running mock pipeline ({args.events} events, dry_run={dry_run})...")
        stream = list(event_stream(n=args.events, attack_ratio=args.attack_ratio, seed=args.seed))
        # Ensure at least one correlated chain is included
        if not any(e.chain_id for e in stream):
            stream = correlated_attack_chain() + stream[: max(0, args.events - 7)]

        alerts = 0
        contained = 0
        chains = 0
        for ev in stream:
            out = pipeline.process_event(ev)
            if out["alert_id"] is not None:
                alerts += 1
            if out["containment"]["contained"]:
                contained += 1
            chains += len(out["chains_triggered"])

        kpis = pipeline.db.get_kpis()
        print(f"[SentinelEDR] Done! Processed={len(stream)}, Alerts={alerts}, Contained={contained}, Chains={chains}")
        print(f"[SentinelEDR] DB KPIs: {kpis}")
    else:
        from telemetry.sysmon_listener import stream_sysmon_events

        print("[SentinelEDR] Starting LIVE Sysmon stream (DRY_RUN=True)...")
        for ev in stream_sysmon_events():
            out = pipeline.process_event(ev)
            if out["alert_id"] is not None:
                print(f"[ALERT] Score={out['detection']['threat_score']} | {ev.image}")


if __name__ == "__main__":
    main()
