"""
ml/active_learner.py
====================
Human-in-the-Loop Active Learning Engine for SentinelEDR.

Collects analyst/user feedback ("Confirm Threat" vs "False Alarm") on flagged
alerts, stores labeled feature vectors in SQLite, and incrementally retrains
Pipeline A (StandardScaler + IsolationForest + SysmonAutoencoder) before
hot-reloading HybridThreatDetector.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from torch.utils.data import DataLoader, TensorDataset

from features.extractor import BehavioralFeatureExtractor
from ml.autoencoder import SysmonAutoencoder

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = _PROJECT_ROOT / "data" / "sentineledr.db"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ActiveLearner:
    """Thread-safe Active Learning manager for Pipeline A."""

    def __init__(
        self,
        db_path: str | Path = DEFAULT_DB_PATH,
        auto_retrain_every: int = 5,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.auto_retrain_every = auto_retrain_every
        self._lock = threading.RLock()
        self._model_version = 1
        self._last_retrained_at: Optional[str] = None
        self._pending_retrain = 0
        self._init_table()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_table(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS active_learning_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id INTEGER,
                    process_guid TEXT,
                    label TEXT NOT NULL,
                    threat_score REAL DEFAULT 0.0,
                    feature_vector_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def record_feedback(
        self,
        alert_id: Optional[int],
        process_guid: str,
        label: str,
        feature_vector: Optional[Dict[str, float]] = None,
        threat_score: float = 0.0,
        detector: Any = None,
    ) -> Dict[str, Any]:
        norm_label = label.strip().lower()
        if norm_label not in {"benign", "malicious"}:
            raise ValueError("label must be 'benign' or 'malicious'")

        feature_names = BehavioralFeatureExtractor.get_feature_names()
        vec_dict = {f: float((feature_vector or {}).get(f, 0.0)) for f in feature_names}

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO active_learning_feedback (
                    alert_id, process_guid, label, threat_score, feature_vector_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    process_guid,
                    norm_label,
                    float(threat_score),
                    json.dumps(vec_dict),
                    _utc_now(),
                ),
            )
            self._pending_retrain += 1

        auto_retrained = False
        if detector is not None and self._pending_retrain >= self.auto_retrain_every:
            self.retrain(detector)
            auto_retrained = True

        status = self.get_status()
        status["auto_retrained"] = auto_retrained
        return status

    def get_status(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM active_learning_feedback").fetchone()[0]
            fp_corrected = conn.execute(
                "SELECT COUNT(*) FROM active_learning_feedback WHERE label='benign'"
            ).fetchone()[0]
            tp_confirmed = conn.execute(
                "SELECT COUNT(*) FROM active_learning_feedback WHERE label='malicious'"
            ).fetchone()[0]

        return {
            "model_version": f"v1.{self._model_version}",
            "total_feedback": int(total),
            "false_alarms_corrected": int(fp_corrected),
            "threats_confirmed": int(tp_confirmed),
            "pending_retrain": int(self._pending_retrain),
            "auto_retrain_every": self.auto_retrain_every,
            "last_retrained_at": self._last_retrained_at,
        }

    def retrain(self, detector: Any) -> Dict[str, Any]:
        """
        Retrain Pipeline A (StandardScaler + IsolationForest + SysmonAutoencoder)
        incorporating all analyst-confirmed benign samples, then hot-reload.
        """
        with self._lock:
            feature_names = BehavioralFeatureExtractor.get_feature_names()
            baseline_csv = _PROJECT_ROOT / "data" / "baseline_normal.csv"
            if baseline_csv.exists():
                base_df = pd.read_csv(baseline_csv)[feature_names]
            else:
                base_df = pd.DataFrame(np.zeros((100, len(feature_names))), columns=feature_names)

            # Pull all benign-labeled feedback rows
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT feature_vector_json FROM active_learning_feedback WHERE label='benign'"
                ).fetchall()

            extra_rows: List[List[float]] = []
            for r in rows:
                d = json.loads(r["feature_vector_json"])
                vec = [float(d.get(col, 0.0)) for col in feature_names]
                # Weight corrected false positives (repeat 3x so model adapts cleanly)
                extra_rows.extend([vec, vec, vec])

            if extra_rows:
                extra_df = pd.DataFrame(extra_rows, columns=feature_names)
                train_df = pd.concat([base_df, extra_df], ignore_index=True)
            else:
                train_df = base_df

            X = train_df.values.astype(np.float64)
            scaler = StandardScaler()
            X_scaled = scaler.fit_transform(X)

            iso_forest = IsolationForest(
                n_estimators=200,
                contamination=0.02,
                n_jobs=2,
                random_state=42,
            )
            iso_forest.fit(X_scaled)
            if_scores = iso_forest.decision_function(X_scaled)

            # Fast CPU retrain of SysmonAutoencoder (25 epochs)
            torch.manual_seed(42)
            ae = SysmonAutoencoder(input_dim=len(feature_names))
            criterion = nn.MSELoss()
            optimizer = torch.optim.Adam(ae.parameters(), lr=1e-3)
            tensor_x = torch.tensor(X_scaled, dtype=torch.float32)
            loader = DataLoader(TensorDataset(tensor_x), batch_size=64, shuffle=True)

            ae.train()
            final_loss = 0.0
            for _ in range(25):
                epoch_loss = 0.0
                for (bx,) in loader:
                    optimizer.zero_grad()
                    recon = ae(bx)
                    loss = criterion(recon, bx)
                    loss.backward()
                    optimizer.step()
                    epoch_loss += loss.item() * bx.size(0)
                final_loss = epoch_loss / len(tensor_x)

            ae.eval()
            with torch.no_grad():
                recon_all = ae(tensor_x).numpy()
            ae_errors = np.mean((X_scaled - recon_all) ** 2, axis=1)

            model_dir = _PROJECT_ROOT / "ml" / "models" / "sysmon"
            model_dir.mkdir(parents=True, exist_ok=True)
            meta_path = model_dir / "meta.json"
            existing_meta = {}
            if meta_path.exists():
                existing_meta = json.loads(meta_path.read_text(encoding="utf-8"))

            meta = {
                "feature_names": feature_names,
                "n_baseline": int(len(X)),
                "seed": 42,
                "if_stats": {
                    "min": float(np.min(if_scores)),
                    "p01": float(np.percentile(if_scores, 1)),
                    "p05": float(np.percentile(if_scores, 5)),
                    "p50": float(np.percentile(if_scores, 50)),
                    "p95": float(np.percentile(if_scores, 95)),
                    "max": float(np.max(if_scores)),
                },
                "ae_stats": {
                    "mean": float(np.mean(ae_errors)),
                    "std": float(np.std(ae_errors)),
                    "p50": float(np.percentile(ae_errors, 50)),
                    "p95": float(np.percentile(ae_errors, 95)),
                    "p99": float(np.percentile(ae_errors, 99)),
                    "max": float(np.max(ae_errors)),
                    "final_train_mse": float(final_loss),
                },
                "fusion_weights": existing_meta.get(
                    "fusion_weights",
                    {"sigma": 0.45, "isolation_forest": 0.30, "autoencoder": 0.25},
                ),
                "anomaly_threshold": existing_meta.get("anomaly_threshold", 40.0),
            }

            joblib.dump(scaler, model_dir / "scaler.joblib")
            joblib.dump(iso_forest, model_dir / "isolation_forest.joblib")
            torch.save(ae.state_dict(), model_dir / "autoencoder.pt")
            meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")

            # Hot-reload live detector
            detector.reload()

            self._model_version += 1
            self._pending_retrain = 0
            self._last_retrained_at = _utc_now()

        status = self.get_status()
        status["retrained"] = True
        status["training_samples"] = int(len(X))
        return status
