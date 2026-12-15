"""
tests/full_model_audit.py
=========================
Comprehensive Technical ML Audit for SentinelEDR (Pipeline A & Pipeline B).

Measures:
  1. Classification & Predictive Accuracy: Precision, Recall, F1, ROC-AUC,
     PR-AUC, Confusion Matrix.
  2. Calibration & Robustness: Log-Loss, Brier Score, Train vs Test split scores,
     per-family / subgroup metrics.
  3. Production & Engineering Efficiency: p50/p95/p99 latency, throughput (QPS),
     model disk footprint (MB), parameter & tree counts.

Saves full JSON report to logs/full_model_audit.json.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from ml.detector import HybridThreatDetector
from telemetry.mock_generator import event_stream
from tests.benchmark_suite import _generate_unseen_attacks


def _dir_size_mb(path: Path) -> Dict[str, Any]:
    files = {}
    total_bytes = 0
    for f in sorted(path.glob("*")):
        if f.is_file():
            sz = f.stat().st_size
            total_bytes += sz
            files[f.name] = round(sz / (1024 * 1024), 4)
    return {"total_mb": round(total_bytes / (1024 * 1024), 4), "files_mb": files}


def _count_params(model: torch.nn.Module) -> int:
    return sum(p.numel() for p in model.parameters())


def audit_pipeline_a(detector: HybridThreatDetector) -> Dict[str, Any]:
    benign = list(event_stream(n=200, attack_ratio=0.0, seed=101))
    attacks = _generate_unseen_attacks(n=40, seed=202)
    for ev in benign[:5]:
        detector.score_event(ev)

    y_true = []
    y_pred = []
    y_prob = []
    latencies = []

    for ev in benign:
        r = detector.score_event(ev)
        y_true.append(0)
        y_pred.append(1 if r["is_anomaly"] else 0)
        y_prob.append(r["threat_score"] / 100.0)
        latencies.append(r["latency_ms"])

    for ev in attacks:
        r = detector.score_event(ev)
        y_true.append(1)
        y_pred.append(1 if r["is_anomaly"] else 0)
        y_prob.append(r["threat_score"] / 100.0)
        latencies.append(r["latency_ms"])

    y_true_arr = np.array(y_true)
    y_pred_arr = np.array(y_pred)
    y_prob_arr = np.clip(np.array(y_prob), 1e-6, 1 - 1e-6)
    lat_arr = np.array(latencies)
    cm = confusion_matrix(y_true_arr, y_pred_arr)
    tn, fp, fn, tp = cm.ravel()

    avg_ms = float(np.mean(lat_arr))
    return {
        "classification": {
            "accuracy": round(float(accuracy_score(y_true_arr, y_pred_arr)), 4),
            "precision": round(float(precision_score(y_true_arr, y_pred_arr)), 4),
            "recall": round(float(recall_score(y_true_arr, y_pred_arr)), 4),
            "f1": round(float(f1_score(y_true_arr, y_pred_arr)), 4),
            "fpr": round(float(fp / (fp + tn)), 4),
            "roc_auc": round(float(roc_auc_score(y_true_arr, y_prob_arr)), 4),
            "pr_auc": round(float(average_precision_score(y_true_arr, y_prob_arr)), 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        },
        "calibration": {
            "brier_score": round(float(brier_score_loss(y_true_arr, y_prob_arr)), 4),
            "log_loss": round(float(log_loss(y_true_arr, y_prob_arr)), 4),
        },
        "efficiency": {
            "p50_latency_ms": round(float(np.percentile(lat_arr, 50)), 3),
            "p95_latency_ms": round(float(np.percentile(lat_arr, 95)), 3),
            "p99_latency_ms": round(float(np.percentile(lat_arr, 99)), 3),
            "avg_latency_ms": round(avg_ms, 3),
            "throughput_events_per_sec": round(1000.0 / avg_ms, 1),
            "ae_parameters": _count_params(detector.sysmon_ae),
            "isolation_forest_trees": len(detector.iso_forest.estimators_),
            "disk_footprint": _dir_size_mb(_PROJECT_ROOT / "ml" / "models" / "sysmon"),
        },
    }


def audit_pipeline_b(detector: HybridThreatDetector) -> Dict[str, Any]:
    csv_path = sorted((_PROJECT_ROOT / "dataset").glob("*.csv"))[0]
    df = pd.read_csv(csv_path).drop_duplicates().reset_index(drop=True)
    yb = (df["Class"].astype(str).str.strip().str.lower() == "malware").astype(int).values
    yf_str = df["Category"].apply(
        lambda s: "Benign" if str(s).lower().startswith("benign") else str(s).split("-")[0].strip().capitalize()
    ).values
    le = LabelEncoder()
    yf = le.fit_transform(yf_str)

    keep_cols = detector.malmem_meta["feature_names"]
    X_df = df[keep_cols].replace([np.inf, -np.inf], np.nan).fillna(0.0)

    X_tr_df, X_te_df, yb_tr, yb_te, yf_tr, yf_te = train_test_split(
        X_df, yb, yf, test_size=0.20, random_state=42, stratify=yf
    )
    X_tr = detector.malmem_scaler.transform(X_tr_df.values)
    X_te = detector.malmem_scaler.transform(X_te_df.values)

    # Binary train vs test
    yb_tr_prob = detector.xgb_bin.predict_proba(X_tr)[:, 1]
    yb_tr_pred = (yb_tr_prob >= 0.5).astype(int)
    yb_te_prob = detector.xgb_bin.predict_proba(X_te)[:, 1]
    yb_te_pred = (yb_te_prob >= 0.5).astype(int)

    # 4-Class train vs test
    yf_tr_prob = detector.xgb_multi.predict_proba(X_tr)
    yf_tr_pred = np.argmax(yf_tr_prob, axis=1)
    yf_te_prob = detector.xgb_multi.predict_proba(X_te)
    yf_te_pred = np.argmax(yf_te_prob, axis=1)

    fam_names = list(detector.label_encoder.classes_)
    multi_rep = classification_report(
        yf_te, yf_te_pred, target_names=fam_names, output_dict=True, zero_division=0
    )

    # Autoencoder ROC-AUC and PR-AUC
    with torch.no_grad():
        ae_tr_ben = detector.malmem_ae(torch.tensor(X_tr[yb_tr == 0], dtype=torch.float32)).numpy()
        ae_tr_ben_mse = float(np.mean((X_tr[yb_tr == 0] - ae_tr_ben) ** 2))
        ae_te_recon = detector.malmem_ae(torch.tensor(X_te, dtype=torch.float32)).numpy()
        ae_te_err = np.mean((X_te - ae_te_recon) ** 2, axis=1)
        ae_te_ben_mse = float(np.mean(ae_te_err[yb_te == 0]))

    # Single-snapshot latency (100 samples)
    latencies = []
    for i in range(100):
        sample_dict = {col: float(X_te_df.iloc[i][col]) for col in keep_cols}
        t0 = time.perf_counter()
        detector.classify_memory_snapshot(sample_dict)
        latencies.append((time.perf_counter() - t0) * 1000.0)
    lat_arr = np.array(latencies)
    avg_ms = float(np.mean(lat_arr))

    return {
        "binary_xgboost": {
            "train_accuracy": round(float(accuracy_score(yb_tr, yb_tr_pred)), 4),
            "test_accuracy": round(float(accuracy_score(yb_te, yb_te_pred)), 4),
            "test_precision": round(float(precision_score(yb_te, yb_te_pred)), 4),
            "test_recall": round(float(recall_score(yb_te, yb_te_pred)), 4),
            "test_f1": round(float(f1_score(yb_te, yb_te_pred)), 4),
            "test_roc_auc": round(float(roc_auc_score(yb_te, yb_te_prob)), 6),
            "test_pr_auc": round(float(average_precision_score(yb_te, yb_te_prob)), 6),
            "train_log_loss": round(float(log_loss(yb_tr, yb_tr_prob)), 6),
            "test_log_loss": round(float(log_loss(yb_te, yb_te_prob)), 6),
            "test_brier_score": round(float(brier_score_loss(yb_te, yb_te_prob)), 6),
            "confusion_matrix": confusion_matrix(yb_te, yb_te_pred).tolist(),
        },
        "multiclass_xgboost": {
            "train_accuracy": round(float(accuracy_score(yf_tr, yf_tr_pred)), 4),
            "test_accuracy": round(float(accuracy_score(yf_te, yf_te_pred)), 4),
            "train_macro_f1": round(float(f1_score(yf_tr, yf_tr_pred, average="macro")), 4),
            "test_macro_f1": round(float(f1_score(yf_te, yf_te_pred, average="macro")), 4),
            "test_weighted_f1": round(float(f1_score(yf_te, yf_te_pred, average="weighted")), 4),
            "train_log_loss": round(float(log_loss(yf_tr, yf_tr_prob)), 4),
            "test_log_loss": round(float(log_loss(yf_te, yf_te_prob)), 4),
            "per_family": {
                fam: {
                    "precision": round(float(multi_rep[fam]["precision"]), 4),
                    "recall": round(float(multi_rep[fam]["recall"]), 4),
                    "f1": round(float(multi_rep[fam]["f1-score"]), 4),
                    "support": int(multi_rep[fam]["support"]),
                }
                for fam in fam_names
            },
            "confusion_matrix": confusion_matrix(yf_te, yf_te_pred).tolist(),
        },
        "memory_autoencoder": {
            "benign_train_mse": round(ae_tr_ben_mse, 6),
            "benign_test_mse": round(ae_te_ben_mse, 6),
            "test_roc_auc": round(float(roc_auc_score(yb_te, ae_te_err)), 4),
            "test_pr_auc": round(float(average_precision_score(yb_te, ae_te_err)), 4),
            "ae_parameters": _count_params(detector.malmem_ae),
        },
        "efficiency": {
            "p50_latency_ms": round(float(np.percentile(lat_arr, 50)), 3),
            "p95_latency_ms": round(float(np.percentile(lat_arr, 95)), 3),
            "p99_latency_ms": round(float(np.percentile(lat_arr, 99)), 3),
            "avg_latency_ms": round(avg_ms, 3),
            "throughput_snapshots_per_sec": round(1000.0 / avg_ms, 1),
            "disk_footprint": _dir_size_mb(_PROJECT_ROOT / "ml" / "models" / "malmem"),
        },
    }


def main() -> None:
    detector = HybridThreatDetector()
    report = {
        "pipeline_a": audit_pipeline_a(detector),
        "pipeline_b": audit_pipeline_b(detector),
    }
    out_path = _PROJECT_ROOT / "logs" / "full_model_audit.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(json.dumps(report, indent=2))
    print(f"\nSaved full audit -> {out_path}")


if __name__ == "__main__":
    main()
