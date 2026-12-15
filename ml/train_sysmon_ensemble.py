"""
ml/train_sysmon_ensemble.py
===========================
Pipeline A — Unsupervised Sysmon Anomaly Engine Trainer.

1. Generates 1,000 pure benign baseline events from telemetry/mock_generator.py (seed=42).
2. Extracts 10-dimensional behavioral feature vectors via BehavioralFeatureExtractor
   (using get_feature_names() as the single source of truth).
3. Saves baseline dataset to data/baseline_normal.csv.
4. Fits StandardScaler on benign baseline.
5. Trains IsolationForest (n_estimators=200, contamination=0.02, n_jobs=2, random_state=42).
6. Trains PyTorch SysmonAutoencoder (10 -> 6 -> 3 -> 6 -> 10, ReLU, MSELoss, 60 epochs,
   Adam, batch_size=64, CPU).
7. Saves artifacts to ml/models/sysmon/:
   - scaler.joblib
   - isolation_forest.joblib
   - autoencoder.pt
   - meta.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from torch.utils.data import DataLoader, TensorDataset

# Ensure project root is on sys.path
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from features.extractor import BehavioralFeatureExtractor
from ml.autoencoder import SysmonAutoencoder
from telemetry.mock_generator import event_stream

# Reproducibility
SEED = 42
np.random.seed(SEED)
torch.manual_seed(SEED)


def train_sysmon_pipeline(
    n_baseline: int = 1000,
    epochs: int = 60,
    batch_size: int = 64,
    lr: float = 1e-3,
) -> dict:
    """Train Pipeline A (Scaler + IsolationForest + SysmonAutoencoder) and save artifacts."""
    data_dir = _PROJECT_ROOT / "data"
    model_dir = _PROJECT_ROOT / "ml" / "models" / "sysmon"
    data_dir.mkdir(parents=True, exist_ok=True)
    model_dir.mkdir(parents=True, exist_ok=True)

    feature_names = BehavioralFeatureExtractor.get_feature_names()
    extractor = BehavioralFeatureExtractor(window_seconds=60)

    print(f"[Pipeline A] Generating {n_baseline} benign baseline events (seed={SEED})...")
    rows = []
    for event in event_stream(n=n_baseline, attack_ratio=0.0, seed=SEED):
        vec, _ = extractor.extract(event)
        rows.append(vec)

    X = np.vstack(rows).astype(np.float64)
    df_baseline = pd.DataFrame(X, columns=feature_names)
    baseline_csv = data_dir / "baseline_normal.csv"
    df_baseline.to_csv(baseline_csv, index=False)
    print(f"[Pipeline A] Saved baseline features -> {baseline_csv} ({df_baseline.shape})")

    # Fit StandardScaler
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    # Train Isolation Forest (resource-capped n_jobs=2)
    print("[Pipeline A] Training IsolationForest (n_estimators=200, contamination=0.02, n_jobs=2)...")
    iso_forest = IsolationForest(
        n_estimators=200,
        contamination=0.02,
        n_jobs=2,
        random_state=SEED,
    )
    iso_forest.fit(X_scaled)
    if_scores = iso_forest.decision_function(X_scaled)

    # Train PyTorch Autoencoder on CPU
    print(f"[Pipeline A] Training SysmonAutoencoder (10->6->3->6->10, {epochs} epochs, CPU)...")
    device = torch.device("cpu")
    model = SysmonAutoencoder(input_dim=len(feature_names)).to(device)
    criterion = nn.MSELoss()
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)

    tensor_x = torch.tensor(X_scaled, dtype=torch.float32)
    loader = DataLoader(TensorDataset(tensor_x), batch_size=batch_size, shuffle=True)

    model.train()
    final_loss = 0.0
    for epoch in range(1, epochs + 1):
        epoch_loss = 0.0
        for (batch_x,) in loader:
            batch_x = batch_x.to(device)
            optimizer.zero_grad()
            recon = model(batch_x)
            loss = criterion(recon, batch_x)
            loss.backward()
            optimizer.step()
            epoch_loss += loss.item() * batch_x.size(0)
        final_loss = epoch_loss / len(tensor_x)
        if epoch in (1, 20, 40, epochs):
            print(f"    Epoch {epoch:>2}/{epochs}  MSE={final_loss:.6f}")

    # Compute baseline reconstruction errors for score normalization
    model.eval()
    with torch.no_grad():
        recon_all = model(tensor_x).numpy()
    ae_errors = np.mean((X_scaled - recon_all) ** 2, axis=1)

    meta = {
        "feature_names": feature_names,
        "n_baseline": int(n_baseline),
        "seed": SEED,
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
        "fusion_weights": {
            "sigma": 0.45,
            "isolation_forest": 0.30,
            "autoencoder": 0.25,
        },
        "anomaly_threshold": 40.0,
    }

    joblib.dump(scaler, model_dir / "scaler.joblib")
    joblib.dump(iso_forest, model_dir / "isolation_forest.joblib")
    torch.save(model.state_dict(), model_dir / "autoencoder.pt")
    with open(model_dir / "meta.json", "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)

    print(f"[Pipeline A] Artifacts saved to {model_dir}")
    return meta


if __name__ == "__main__":
    train_sysmon_pipeline()
