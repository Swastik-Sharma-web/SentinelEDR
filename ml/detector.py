"""
ml/detector.py
==============
Unified Real-Time Threat Detector for SentinelEDR Phase 3.

Combines:
  - Pipeline A (Sysmon Unsupervised Ensemble + Sigma Rules):
      Hot-loads ml/models/sysmon/ (StandardScaler, IsolationForest,
      SysmonAutoencoder, meta.json) + SigmaEngine + BehavioralFeatureExtractor.
      Scores TelemetryEvent objects in real time into a 0-100 threat_score,
      populating event.threat_score and event.is_anomaly.
      Triggers shap.TreeExplainer ONLY when threat_score >= 40 to keep
      average latency <= 15 ms, returning top-3 contributing features with
      percentage impact.

  - Pipeline B (CIC-MalMem-2022 Memory Forensics Classifier):
      Loads ml/models/malmem/ (StandardScaler, Binary XGBoost, 4-Class XGBoost,
      LabelEncoder, MalMemAutoencoder) and exposes classify_memory_snapshot()
      for malware family attribution + SHAP explanations.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import shap
import torch

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from sklearn.ensemble._iforest import _average_path_length

from detection.sigma_engine import SigmaEngine, SigmaMatch
from features.extractor import BehavioralFeatureExtractor
from ml.autoencoder import MalMemAutoencoder, SysmonAutoencoder
from telemetry.schema import TelemetryEvent

_SIGMA_SEVERITY_SCORE = {
    "informational": 15.0,
    "low": 35.0,
    "medium": 60.0,
    "high": 85.0,
    "critical": 100.0,
}


class HybridThreatDetector:
    """
    Dual-pipeline real-time detector:
      - score_event(event) -> dict with threat_score (0-100), is_anomaly,
        sigma_matches, top_3_features (when threat_score >= 40), latency_ms.
      - classify_memory_snapshot(feature_dict) -> dict with is_malware,
        malware_probability, predicted_family, family_probabilities,
        ae_reconstruction_error, top_3_features.
    """

    def __init__(
        self,
        sysmon_model_dir: str | Path = _PROJECT_ROOT / "ml" / "models" / "sysmon",
        malmem_model_dir: str | Path = _PROJECT_ROOT / "ml" / "models" / "malmem",
        rules_dir: str | Path = _PROJECT_ROOT / "rules",
        shap_trigger_threshold: float = 40.0,
    ) -> None:
        self.sysmon_model_dir = Path(sysmon_model_dir)
        self.malmem_model_dir = Path(malmem_model_dir)
        self.rules_dir = Path(rules_dir)
        self.shap_trigger_threshold = shap_trigger_threshold

        # Pipeline A components
        self.sigma_engine = SigmaEngine(self.rules_dir)
        self.extractor = BehavioralFeatureExtractor(window_seconds=60)
        self.sysmon_scaler = None
        self.iso_forest = None
        self.sysmon_ae: Optional[SysmonAutoencoder] = None
        self.sysmon_meta: Dict[str, Any] = {}
        self._if_explainer: Optional[shap.TreeExplainer] = None

        # Pipeline B components (loaded if directory exists)
        self.malmem_scaler = None
        self.xgb_bin = None
        self.xgb_multi = None
        self.label_encoder = None
        self.malmem_ae: Optional[MalMemAutoencoder] = None
        self.malmem_meta: Dict[str, Any] = {}
        self._malmem_explainer: Optional[shap.TreeExplainer] = None

        self._load_sysmon_pipeline()
        self._load_malmem_pipeline()

    # ------------------------------------------------------------------
    # Hot-loading
    # ------------------------------------------------------------------

    def _load_sysmon_pipeline(self) -> None:
        meta_path = self.sysmon_model_dir / "meta.json"
        if not meta_path.exists():
            raise FileNotFoundError(
                f"Pipeline A artifacts not found in {self.sysmon_model_dir}. "
                "Run `python ml/train_sysmon_ensemble.py` first."
            )
        with open(meta_path, "r", encoding="utf-8") as fh:
            self.sysmon_meta = json.load(fh)

        self.sysmon_scaler = joblib.load(self.sysmon_model_dir / "scaler.joblib")
        self.iso_forest = joblib.load(self.sysmon_model_dir / "isolation_forest.joblib")
        # Use single-thread for low-latency single-event inference (training used n_jobs=2)
        self.iso_forest.n_jobs = 1
        self._if_precomp = self._precompute_if_trees(self.iso_forest)

        n_features = len(self.sysmon_meta["feature_names"])
        ae = SysmonAutoencoder(input_dim=n_features)
        ae.load_state_dict(
            torch.load(self.sysmon_model_dir / "autoencoder.pt", map_location="cpu", weights_only=True)
        )
        ae.eval()
        self.sysmon_ae = ae
        self._if_explainer = shap.TreeExplainer(self.iso_forest)

    def _load_malmem_pipeline(self) -> None:
        meta_path = self.malmem_model_dir / "meta.json"
        if not meta_path.exists():
            return  # Optional until Pipeline B is trained

        with open(meta_path, "r", encoding="utf-8") as fh:
            self.malmem_meta = json.load(fh)

        self.malmem_scaler = joblib.load(self.malmem_model_dir / "scaler.joblib")
        self.xgb_bin = joblib.load(self.malmem_model_dir / "xgb_binary.joblib")
        self.xgb_multi = joblib.load(self.malmem_model_dir / "xgb_multiclass.joblib")
        self.label_encoder = joblib.load(self.malmem_model_dir / "label_encoder.joblib")

        n_features = len(self.malmem_meta["feature_names"])
        ae = MalMemAutoencoder(input_dim=n_features)
        ae.load_state_dict(
            torch.load(self.malmem_model_dir / "autoencoder.pt", map_location="cpu", weights_only=True)
        )
        ae.eval()
        self.malmem_ae = ae
        try:
            self._malmem_explainer = shap.TreeExplainer(self.xgb_bin)
        except Exception:
            self._malmem_explainer = None

    def reload(self) -> None:
        """Hot-reload both pipelines from disk."""
        self._load_sysmon_pipeline()
        self._load_malmem_pipeline()

    # ------------------------------------------------------------------
    # Pipeline A: Real-time Sysmon scoring
    # ------------------------------------------------------------------

    @staticmethod
    def _precompute_if_trees(iso_forest) -> Dict[str, Any]:
        """Precompute node depths + leaf path adjustments for <2ms exact IF inference."""
        trees = []
        for est, feat in zip(iso_forest.estimators_, iso_forest.estimators_features_):
            tree = est.tree_
            depths = np.zeros(tree.node_count, dtype=np.float64)
            stack = [(0, 0)]
            while stack:
                nid, d = stack.pop()
                depths[nid] = d
                if tree.children_left[nid] != -1:
                    stack.append((tree.children_left[nid], d + 1))
                    stack.append((tree.children_right[nid], d + 1))
            adj = _average_path_length(tree.n_node_samples.astype(np.float64))
            eff_depths = (depths + adj).tolist()
            trees.append((tree, feat, len(feat), eff_depths))
        c_max = float(_average_path_length(np.array([iso_forest.max_samples_]))[0])
        return {
            "trees": trees,
            "n_trees": len(trees),
            "c_max": c_max,
            "offset": float(iso_forest.offset_),
        }

    def _fast_if_decision_function(self, x_scaled: np.ndarray) -> float:
        """Exact, low-latency (<2ms) equivalent of iso_forest.decision_function(x_scaled)."""
        x32 = np.ascontiguousarray(x_scaled, dtype=np.float32)
        n_feats = x32.shape[1]
        total_depth = 0.0
        for tree, feat, feat_len, eff_depths in self._if_precomp["trees"]:
            x_in = x32 if feat_len == n_feats else x32[:, feat]
            leaf = int(tree.apply(x_in)[0])
            total_depth += eff_depths[leaf]
        mean_depth = total_depth / self._if_precomp["n_trees"]
        score_sample = -(2.0 ** (-mean_depth / self._if_precomp["c_max"]))
        return score_sample - self._if_precomp["offset"]

    def _normalize_if_score(self, if_raw: float) -> float:
        """Convert IsolationForest decision_function to 0-100 risk score."""
        stats = self.sysmon_meta["if_stats"]
        threshold = stats["p01"]
        # Sigmoid centered at p01: negative decision_function -> high risk
        logit = np.clip(-25.0 * (if_raw - threshold), -30.0, 30.0)
        return float(100.0 / (1.0 + np.exp(-logit)))

    def _normalize_ae_error(self, ae_err: float) -> float:
        """Convert Autoencoder MSE reconstruction error to 0-100 risk score."""
        stats = self.sysmon_meta["ae_stats"]
        mean = stats["mean"]
        std = max(stats["std"], 1e-4)
        z = (ae_err - mean) / std
        if z <= 1.5:
            return 0.0
        return float(np.clip(100.0 * (1.0 - np.exp(-(z - 1.5) / 3.5)), 0.0, 100.0))

    @staticmethod
    def _sigma_score(matches: List[SigmaMatch]) -> float:
        if not matches:
            return 0.0
        return max(_SIGMA_SEVERITY_SCORE.get(m.severity, 60.0) for m in matches)

    def _explain_sysmon_shap(
        self, x_scaled: np.ndarray
    ) -> List[Dict[str, Any]]:
        """Compute top-3 contributing features via SHAP TreeExplainer."""
        if self._if_explainer is None:
            return []
        shap_vals = self._if_explainer.shap_values(x_scaled)
        if isinstance(shap_vals, list):
            vals = np.asarray(shap_vals[0]).reshape(-1)
        else:
            vals = np.asarray(shap_vals).reshape(-1)

        # For IsolationForest, negative SHAP pushes toward anomaly; abs gives magnitude
        abs_vals = np.abs(vals)
        total = float(np.sum(abs_vals))
        feature_names = self.sysmon_meta["feature_names"]
        top_idx = np.argsort(abs_vals)[::-1][:3]

        results = []
        for idx in top_idx:
            pct = (float(abs_vals[idx]) / total * 100.0) if total > 1e-9 else 0.0
            results.append(
                {
                    "feature": feature_names[idx],
                    "impact_pct": round(pct, 2),
                    "shap_value": round(float(vals[idx]), 4),
                }
            )
        return results

    def score_event(self, event: TelemetryEvent) -> Dict[str, Any]:
        """
        Score a single TelemetryEvent in real time.
        Mutates event.threat_score, event.is_anomaly, and event.sigma_matches.
        """
        t0 = time.perf_counter()

        # 1. Sigma evaluation
        sigma_matches = self.sigma_engine.evaluate(event)
        sigma_risk = self._sigma_score(sigma_matches)

        # 2. Feature extraction & scaling
        vec, named = self.extractor.extract(event)
        x_scaled = self.sysmon_scaler.transform(vec.reshape(1, -1))

        # 3. Isolation Forest score (fast precomputed exact path)
        if_raw = self._fast_if_decision_function(x_scaled)
        if_risk = self._normalize_if_score(if_raw)

        # 4. PyTorch Autoencoder reconstruction error
        with torch.no_grad():
            x_t = torch.tensor(x_scaled, dtype=torch.float32)
            recon = self.sysmon_ae(x_t).numpy()
        ae_err = float(np.mean((x_scaled - recon) ** 2))
        ae_risk = self._normalize_ae_error(ae_err)

        # 5. Ensemble fusion
        weights = self.sysmon_meta.get(
            "fusion_weights",
            {"sigma": 0.45, "isolation_forest": 0.30, "autoencoder": 0.25},
        )
        w_sig = weights["sigma"]
        w_if = weights["isolation_forest"]
        w_ae = weights["autoencoder"]

        fused = w_sig * sigma_risk + w_if * if_risk + w_ae * ae_risk
        # Pure ML unsupervised floor for zero-day / Sigma-less anomalies
        # Cap pure-AE floor at 55.0 so long benign CLI strings never trigger auto-kill (>=80)
        ml_only = min(75.0, (w_if * if_risk + w_ae * ae_risk) / max(w_if + w_ae, 1e-6))
        ae_floor = min(55.0, 0.80 * ae_risk) if ae_risk >= 52.0 else 0.0
        # High/critical Sigma rules reflect true rule severity
        sigma_floor = 0.95 * sigma_risk if sigma_risk >= 80.0 else (0.75 * sigma_risk if sigma_risk >= 60.0 else 0.0)
        threat_score = float(np.clip(max(fused, ml_only, ae_floor, sigma_floor), 0.0, 100.0))

        threshold = float(self.sysmon_meta.get("anomaly_threshold", 40.0))
        is_anomaly = bool(threat_score >= threshold)

        # 6. Conditional SHAP explanation (only when threat_score >= 40)
        top_features: List[Dict[str, Any]] = []
        if threat_score >= self.shap_trigger_threshold:
            top_features = self._explain_sysmon_shap(x_scaled)

        # Populate event dataclass in-place
        event.threat_score = round(threat_score, 2)
        event.is_anomaly = is_anomaly
        event.sigma_matches = [m.rule_id for m in sigma_matches]

        latency_ms = (time.perf_counter() - t0) * 1000.0

        return {
            "threat_score": event.threat_score,
            "is_anomaly": is_anomaly,
            "sigma_risk": round(sigma_risk, 2),
            "if_risk": round(if_risk, 2),
            "ae_risk": round(ae_risk, 2),
            "sigma_matches": [m.rule_id for m in sigma_matches],
            "top_3_features": top_features,
            "features": named,
            "latency_ms": round(latency_ms, 3),
        }

    # ------------------------------------------------------------------
    # Pipeline B: CIC-MalMem-2022 Memory Forensics Classification
    # ------------------------------------------------------------------

    def classify_memory_snapshot(
        self, feature_dict: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Classify a memory forensics feature snapshot using Pipeline B
        (Binary XGBoost + 4-Class Family XGBoost + Memory Autoencoder + SHAP).
        """
        if self.xgb_bin is None or self.malmem_scaler is None:
            raise RuntimeError(
                "Pipeline B artifacts not loaded. "
                "Run `python ml/train_malmem_classifier.py` first."
            )

        feature_names: List[str] = self.malmem_meta["feature_names"]
        row = np.array(
            [float(feature_dict.get(col, 0.0)) for col in feature_names],
            dtype=np.float64,
        ).reshape(1, -1)
        row = np.nan_to_num(row, nan=0.0, posinf=0.0, neginf=0.0)
        x_scaled = self.malmem_scaler.transform(row)

        # Binary prediction
        bin_prob = float(self.xgb_bin.predict_proba(x_scaled)[0, 1])
        is_malware = bool(bin_prob >= 0.5)

        # 4-class family prediction
        fam_probs_arr = self.xgb_multi.predict_proba(x_scaled)[0]
        fam_idx = int(np.argmax(fam_probs_arr))
        predicted_family = str(self.label_encoder.inverse_transform([fam_idx])[0])
        family_probabilities = {
            str(cls): round(float(prob), 4)
            for cls, prob in zip(self.label_encoder.classes_, fam_probs_arr)
        }

        # Autoencoder reconstruction error
        with torch.no_grad():
            x_t = torch.tensor(x_scaled, dtype=torch.float32)
            recon = self.malmem_ae(x_t).numpy()
        ae_err = float(np.mean((x_scaled - recon) ** 2))

        # SHAP explanation (top 3 features, with version-safe fallback)
        if self._malmem_explainer is not None:
            shap_vals = self._malmem_explainer.shap_values(x_scaled)
            if isinstance(shap_vals, list):
                vals = np.asarray(shap_vals[1]).reshape(-1)
            else:
                vals = np.asarray(shap_vals).reshape(-1)
        else:
            gains = np.asarray(self.xgb_bin.feature_importances_, dtype=np.float64)
            vals = gains * np.abs(x_scaled).reshape(-1)
        abs_vals = np.abs(vals)
        total = float(np.sum(abs_vals))
        top_idx = np.argsort(abs_vals)[::-1][:3]
        top_3 = [
            {
                "feature": feature_names[i],
                "impact_pct": round((float(abs_vals[i]) / total * 100.0) if total > 1e-9 else 0.0, 2),
                "shap_value": round(float(vals[i]), 4),
            }
            for i in top_idx
        ]

        return {
            "is_malware": is_malware,
            "malware_probability": round(bin_prob, 4),
            "predicted_family": predicted_family,
            "family_probabilities": family_probabilities,
            "ae_reconstruction_error": round(ae_err, 4),
            "top_3_features": top_3,
        }
