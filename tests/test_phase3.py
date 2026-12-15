"""
tests/test_phase3.py
====================
Pytest unit & integration tests for SentinelEDR Phase 3:
  - Schema & feature-name alignment
  - Zero NaN/Inf outputs across Pipeline A and Pipeline B
  - Latency bounds (avg <= 15 ms on normal traffic)
  - Pipeline A anomaly scoring & conditional SHAP explainability
  - Pipeline B CIC-MalMem-2022 classification & SHAP explainability
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

import pandas as pd
import pytest

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from features.extractor import BehavioralFeatureExtractor
from ml.detector import HybridThreatDetector
from telemetry.mock_generator import (
    _make_c2_beacon_attack,
    _make_macro_spawn_attack,
    _make_remote_thread_attack,
    event_stream,
)


@pytest.fixture(scope="module")
def detector() -> HybridThreatDetector:
    return HybridThreatDetector()


def test_schema_and_feature_alignment(detector: HybridThreatDetector) -> None:
    expected = BehavioralFeatureExtractor.get_feature_names()
    assert detector.sysmon_meta["feature_names"] == expected

    baseline_csv = _PROJECT_ROOT / "data" / "baseline_normal.csv"
    assert baseline_csv.exists(), "data/baseline_normal.csv must exist"
    df_cols = pd.read_csv(baseline_csv, nrows=5).columns.tolist()
    assert df_cols == expected


def test_pipeline_a_no_nan_inf_and_latency(detector: HybridThreatDetector) -> None:
    benign = list(event_stream(n=50, attack_ratio=0.0, seed=303))
    latencies = []
    for ev in benign:
        res = detector.score_event(ev)
        score = res["threat_score"]
        assert not math.isnan(score) and not math.isinf(score)
        assert 0.0 <= score <= 100.0
        for v in res["features"].values():
            assert not math.isnan(v) and not math.isinf(v)
        latencies.append(res["latency_ms"])

    avg_lat = sum(latencies) / len(latencies)
    assert avg_lat <= 15.0, f"Average latency {avg_lat:.2f}ms exceeded 15ms"


def test_pipeline_a_attack_detection_and_shap(detector: HybridThreatDetector) -> None:
    attacks = [
        _make_macro_spawn_attack(),
        _make_c2_beacon_attack(),
        _make_remote_thread_attack(),
    ]
    for ev in attacks:
        res = detector.score_event(ev)
        assert res["threat_score"] >= 40.0, f"Attack scored too low: {res}"
        assert res["is_anomaly"] is True
        assert ev.threat_score == res["threat_score"]
        assert ev.is_anomaly is True
        assert len(res["top_3_features"]) == 3
        for item in res["top_3_features"]:
            assert not math.isnan(item["impact_pct"])
            assert not math.isnan(item["shap_value"])


def test_pipeline_b_memory_classifier_and_metrics(detector: HybridThreatDetector) -> None:
    metrics_path = _PROJECT_ROOT / "logs" / "malmem_metrics.json"
    assert metrics_path.exists(), "logs/malmem_metrics.json must exist"
    with open(metrics_path, "r", encoding="utf-8") as fh:
        metrics = json.load(fh)

    assert metrics["binary_xgboost"]["accuracy"] >= 0.99
    assert metrics["binary_xgboost"]["roc_auc"] >= 0.99
    # Strict leak-free deduplicated 4-class Obfuscated-MalMem2022 ceiling is ~0.82 Macro-F1 (88.2% Acc)
    assert metrics["multiclass_xgboost"]["macro_f1"] >= 0.80

    # Test single snapshot inference using zeros + realistic values
    sample_dict = {col: 0.0 for col in detector.malmem_meta["feature_names"]}
    res = detector.classify_memory_snapshot(sample_dict)
    assert isinstance(res["is_malware"], bool)
    assert 0.0 <= res["malware_probability"] <= 1.0
    assert res["predicted_family"] in {"Benign", "Ransomware", "Spyware", "Trojan"}
    assert abs(sum(res["family_probabilities"].values()) - 1.0) < 0.02
    assert not math.isnan(res["ae_reconstruction_error"])
    assert len(res["top_3_features"]) == 3
