"""
tests/benchmark_suite.py
========================
Automated Benchmark Suite for SentinelEDR Phase 3 (Pipeline A).

Evaluates HybridThreatDetector on:
  - 200 unseen benign events (seed=101, attack_ratio=0.0)
  -  40 simulated attack events (all 5 TTPs + multi-stage attack stages)

Measures:
  - Recall, Precision, F1, Accuracy, False Positive Rate (FPR)
  - Average Latency (ms), P95 Latency (ms)

Saves results to logs/benchmark_metrics.json.
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path
from typing import Dict, Any, List

import numpy as np

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from ml.detector import HybridThreatDetector
from telemetry.mock_generator import (
    _ATTACK_SCENARIOS,
    correlated_attack_chain,
    event_stream,
)


def _generate_unseen_attacks(n: int = 40, seed: int = 202) -> List:
    rng = random.Random(seed)
    attacks = []
    # Include stages 1..6 of a correlated chain (stage 0 is benign doc open)
    chain_attacks = correlated_attack_chain()[1:]
    attacks.extend(chain_attacks)
    while len(attacks) < n:
        builder = rng.choice(_ATTACK_SCENARIOS)
        attacks.append(builder())
    return attacks[:n]


def run_benchmark(
    n_benign: int = 200,
    n_attack: int = 40,
    benign_seed: int = 101,
    attack_seed: int = 202,
) -> Dict[str, Any]:
    detector = HybridThreatDetector()

    benign_events = list(event_stream(n=n_benign, attack_ratio=0.0, seed=benign_seed))
    attack_events = _generate_unseen_attacks(n=n_attack, seed=attack_seed)

    # Warm-up 5 events so JIT/caches settle
    for ev in benign_events[:5]:
        detector.score_event(ev)

    latencies: List[float] = []
    tp = fp = tn = fn = 0
    benign_scores: List[float] = []
    attack_scores: List[float] = []

    for ev in benign_events:
        res = detector.score_event(ev)
        latencies.append(res["latency_ms"])
        benign_scores.append(res["threat_score"])
        if res["is_anomaly"]:
            fp += 1
        else:
            tn += 1

    for ev in attack_events:
        res = detector.score_event(ev)
        latencies.append(res["latency_ms"])
        attack_scores.append(res["threat_score"])
        if res["is_anomaly"]:
            tp += 1
        else:
            fn += 1

    recall = tp / max(tp + fn, 1)
    precision = tp / max(tp + fp, 1)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / max(fp + tn, 1)
    accuracy = (tp + tn) / max(tp + tn + fp + fn, 1)

    avg_latency_ms = float(np.mean(latencies))
    p95_latency_ms = float(np.percentile(latencies, 95))

    metrics = {
        "n_benign": n_benign,
        "n_attack": n_attack,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "fpr": round(fpr, 4),
        "avg_latency_ms": round(avg_latency_ms, 3),
        "p95_latency_ms": round(p95_latency_ms, 3),
        "mean_benign_score": round(float(np.mean(benign_scores)), 2),
        "mean_attack_score": round(float(np.mean(attack_scores)), 2),
        "targets_met": {
            "recall_ge_92pct": recall >= 0.92,
            "fpr_le_3pct": fpr <= 0.03,
            "avg_latency_le_15ms": avg_latency_ms <= 15.0,
        },
    }

    logs_dir = _PROJECT_ROOT / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    out_path = logs_dir / "benchmark_metrics.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(metrics, fh, indent=2)

    print("=" * 68)
    print("  SentinelEDR — Phase 3 Pipeline A Benchmark")
    print("=" * 68)
    print(f"  Benign evaluated : {n_benign}  (TN={tn}, FP={fp}, FPR={fpr*100:.2f}%)")
    print(f"  Attack evaluated : {n_attack}  (TP={tp}, FN={fn}, Recall={recall*100:.2f}%)")
    print(f"  Precision        : {precision*100:.2f}%  |  F1: {f1:.4f}")
    print(f"  Avg Latency      : {avg_latency_ms:.3f} ms  |  P95: {p95_latency_ms:.3f} ms")
    print(f"  Targets Met      : {metrics['targets_met']}")
    print(f"  Saved to         : {out_path}")
    print("=" * 68)
    return metrics


if __name__ == "__main__":
    run_benchmark()
