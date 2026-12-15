"""
ml/train_malmem_classifier.py
=============================
Pipeline B — CIC-MalMem-2022 Memory Forensics Classifier Trainer.

Strict Data Hygiene (Zero Leakage):
  1. Auto-discovers the .csv file inside dataset/.
  2. Drops exact duplicate rows BEFORE splitting.
  3. Parses `Class` -> binary (Benign=0, Malware=1) and `Category` -> 4-class
     family labels (Benign, Ransomware, Spyware, Trojan).
  4. Performs stratified 80/20 train/test split (random_state=42).
  5. Drops zero-variance / constant columns identified on X_train.
  6. Fits StandardScaler ONLY on X_train.
  7. Trains:
     - Binary XGBoost Classifier (n_estimators=300, max_depth=6, lr=0.08, n_jobs=2)
     - 4-Class XGBoost Classifier (n_estimators=300, max_depth=6, lr=0.08, n_jobs=2)
     - PyTorch MalMemAutoencoder trained ONLY on Benign X_train rows (batch_size=64, CPU)
  8. Computes SHAP TreeExplainer top-10 global feature importances.
  9. Saves models to ml/models/malmem/ and metrics to logs/malmem_metrics.json.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import shap
import torch
import torch.nn as nn
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.utils.class_weight import compute_sample_weight
from torch.utils.data import DataLoader, TensorDataset
from xgboost import XGBClassifier

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from ml.autoencoder import MalMemAutoencoder

SEED = 42
np.random.seed(SEED)
torch.manual_seed(SEED)


def _discover_dataset_csv(dataset_dir: Path) -> Path:
    csvs = sorted(dataset_dir.glob("*.csv"))
    if csvs:
        return csvs[0]
    cloud_sample = _PROJECT_ROOT / "data" / "malmem_cloud_sample.csv"
    if cloud_sample.exists():
        return cloud_sample
    raise FileNotFoundError(f"No .csv file found inside {dataset_dir} or {cloud_sample}")


def _parse_family(category_val: str) -> str:
    """Map CIC-MalMem-2022 Category string to 4-class family label."""
    s = str(category_val).strip()
    if s.lower().startswith("benign"):
        return "Benign"
    prefix = s.split("-")[0].strip().capitalize()
    if prefix in {"Ransomware", "Spyware", "Trojan"}:
        return prefix
    return prefix


def train_malmem_pipeline(
    ae_epochs: int = 35,
    batch_size: int = 64,
    lr: float = 1e-3,
) -> dict:
    """Train Pipeline B on CIC-MalMem-2022 with strict leakage-free hygiene."""
    dataset_dir = _PROJECT_ROOT / "dataset"
    model_dir = _PROJECT_ROOT / "ml" / "models" / "malmem"
    logs_dir = _PROJECT_ROOT / "logs"
    model_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    csv_path = _discover_dataset_csv(dataset_dir)
    print(f"[Pipeline B] Loading dataset: {csv_path.name}")
    df = pd.read_csv(csv_path)
    raw_rows = len(df)

    # 1. Drop exact duplicate rows BEFORE splitting
    df = df.drop_duplicates().reset_index(drop=True)
    dedup_rows = len(df)
    print(f"[Pipeline B] Deduplication: {raw_rows} -> {dedup_rows} rows ({raw_rows - dedup_rows} duplicates removed)")

    # 2. Parse labels
    if "Class" not in df.columns or "Category" not in df.columns:
        raise ValueError("Dataset must contain 'Class' and 'Category' columns.")

    y_binary = (df["Class"].astype(str).str.strip().str.lower() == "malware").astype(int).values
    y_family_str = df["Category"].apply(_parse_family).values

    label_encoder = LabelEncoder()
    y_family = label_encoder.fit_transform(y_family_str)
    family_classes = list(label_encoder.classes_)
    print(f"[Pipeline B] Family classes: {family_classes}")

    # 3. Extract numeric feature columns
    feature_df = df.drop(columns=["Class", "Category"]).select_dtypes(include=[np.number])
    feature_df = feature_df.replace([np.inf, -np.inf], np.nan).fillna(0.0)

    # 4. Stratified 80/20 split BEFORE any variance filtering or scaling
    X_train_df, X_test_df, yb_train, yb_test, yf_train, yf_test = train_test_split(
        feature_df,
        y_binary,
        y_family,
        test_size=0.20,
        random_state=SEED,
        stratify=y_family,
    )

    # 5. Drop zero-variance / constant columns (identified on X_train only)
    variances = X_train_df.var(axis=0)
    keep_cols = variances[variances > 0.0].index.tolist()
    dropped_cols = [c for c in X_train_df.columns if c not in keep_cols]
    X_train_df = X_train_df[keep_cols]
    X_test_df = X_test_df[keep_cols]
    print(f"[Pipeline B] Features kept: {len(keep_cols)} (dropped {len(dropped_cols)} zero-variance cols)")

    # 6. Fit StandardScaler ONLY on X_train
    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train_df.values)
    X_test = scaler.transform(X_test_df.values)

    # 7. Binary XGBoost Classifier
    print("[Pipeline B] Training Binary XGBoost Classifier (n_estimators=300, max_depth=6, n_jobs=2)...")
    xgb_bin = XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.08,
        n_jobs=2,
        random_state=SEED,
        eval_metric="logloss",
        tree_method="hist",
    )
    xgb_bin.fit(X_train, yb_train)

    yb_pred = xgb_bin.predict(X_test)
    yb_prob = xgb_bin.predict_proba(X_test)[:, 1]

    bin_metrics = {
        "accuracy": float(accuracy_score(yb_test, yb_pred)),
        "precision": float(precision_score(yb_test, yb_pred, zero_division=0)),
        "recall": float(recall_score(yb_test, yb_pred, zero_division=0)),
        "f1": float(f1_score(yb_test, yb_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(yb_test, yb_prob)),
        "confusion_matrix": confusion_matrix(yb_test, yb_pred).tolist(),
    }
    print(f"[Pipeline B] Binary Test — Acc={bin_metrics['accuracy']:.4f}, AUC={bin_metrics['roc_auc']:.4f}, F1={bin_metrics['f1']:.4f}")

    # 8. 4-Class Family XGBoost Classifier (tuned for fine-grained malware families)
    print("[Pipeline B] Training 4-Class Family XGBoost Classifier (n_estimators=500, max_depth=10, lr=0.06, n_jobs=2)...")
    sample_weights = compute_sample_weight(class_weight="balanced", y=yf_train)
    xgb_multi = XGBClassifier(
        n_estimators=500,
        max_depth=10,
        learning_rate=0.06,
        subsample=0.85,
        colsample_bytree=0.85,
        min_child_weight=1,
        n_jobs=2,
        random_state=SEED,
        eval_metric="mlogloss",
        tree_method="hist",
    )
    xgb_multi.fit(X_train, yf_train, sample_weight=sample_weights)

    yf_pred = xgb_multi.predict(X_test)
    multi_report = classification_report(
        yf_test, yf_pred, target_names=family_classes, output_dict=True, zero_division=0
    )
    per_family_f1 = {
        cls_name: float(multi_report[cls_name]["f1-score"])
        for cls_name in family_classes
    }
    multi_metrics = {
        "accuracy": float(accuracy_score(yf_test, yf_pred)),
        "macro_f1": float(f1_score(yf_test, yf_pred, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(yf_test, yf_pred, average="weighted", zero_division=0)),
        "per_family_f1": per_family_f1,
        "confusion_matrix": confusion_matrix(yf_test, yf_pred).tolist(),
    }
    print(f"[Pipeline B] 4-Class Test — Acc={multi_metrics['accuracy']:.4f}, Macro-F1={multi_metrics['macro_f1']:.4f}")
    print(f"             Per-Family F1: {per_family_f1}")

    # 9. PyTorch Memory Autoencoder (trained ONLY on Benign X_train rows)
    X_train_benign = X_train[yb_train == 0]
    print(f"[Pipeline B] Training MalMemAutoencoder on {len(X_train_benign)} benign train rows ({ae_epochs} epochs, CPU)...")
    device = torch.device("cpu")
    ae_model = MalMemAutoencoder(input_dim=len(keep_cols)).to(device)
    criterion = nn.MSELoss()
    optimizer = torch.optim.Adam(ae_model.parameters(), lr=lr)

    tensor_benign = torch.tensor(X_train_benign, dtype=torch.float32)
    loader = DataLoader(TensorDataset(tensor_benign), batch_size=batch_size, shuffle=True)

    ae_model.train()
    for epoch in range(1, ae_epochs + 1):
        epoch_loss = 0.0
        for (bx,) in loader:
            optimizer.zero_grad()
            recon = ae_model(bx)
            loss = criterion(recon, bx)
            loss.backward()
            optimizer.step()
            epoch_loss += loss.item() * bx.size(0)
        if epoch in (1, 15, ae_epochs):
            print(f"    AE Epoch {epoch:>2}/{ae_epochs}  MSE={epoch_loss / len(tensor_benign):.6f}")

    ae_model.eval()
    with torch.no_grad():
        benign_recon = ae_model(tensor_benign).numpy()
        benign_err = np.mean((X_train_benign - benign_recon) ** 2, axis=1)
        test_recon = ae_model(torch.tensor(X_test, dtype=torch.float32)).numpy()
        test_err = np.mean((X_test - test_recon) ** 2, axis=1)

    ae_auc = float(roc_auc_score(yb_test, test_err))
    print(f"[Pipeline B] Memory Autoencoder Unsupervised Binary ROC-AUC={ae_auc:.4f}")

    # 10. SHAP TreeExplainer top-10 global feature importances (with version-safe fallback)
    print("[Pipeline B] Computing SHAP TreeExplainer top-10 global importances...")
    try:
        shap_sample_idx = np.random.RandomState(SEED).choice(
            len(X_test), size=min(400, len(X_test)), replace=False
        )
        X_shap = X_test[shap_sample_idx]
        explainer = shap.TreeExplainer(xgb_bin)
        shap_values = explainer.shap_values(X_shap)
        if isinstance(shap_values, list):
            shap_vals = np.abs(shap_values[1])
        else:
            shap_vals = np.abs(shap_values)
        mean_abs_shap = np.mean(shap_vals, axis=0)
    except Exception as exc:
        print(f"[Pipeline B] SHAP TreeExplainer fallback to XGBoost gain importances ({exc})")
        mean_abs_shap = np.asarray(xgb_bin.feature_importances_, dtype=np.float64)

    top_idx = np.argsort(mean_abs_shap)[::-1][:10]
    top10_shap = [
        {"feature": keep_cols[i], "mean_abs_shap": float(mean_abs_shap[i])}
        for i in top_idx
    ]

    # Save artifacts
    joblib.dump(scaler, model_dir / "scaler.joblib")
    joblib.dump(xgb_bin, model_dir / "xgb_binary.joblib")
    joblib.dump(xgb_multi, model_dir / "xgb_multiclass.joblib")
    joblib.dump(label_encoder, model_dir / "label_encoder.joblib")
    torch.save(ae_model.state_dict(), model_dir / "autoencoder.pt")

    meta = {
        "feature_names": keep_cols,
        "dropped_zero_var_cols": dropped_cols,
        "family_classes": family_classes,
        "ae_benign_stats": {
            "mean": float(np.mean(benign_err)),
            "std": float(np.std(benign_err)),
            "p95": float(np.percentile(benign_err, 95)),
            "p99": float(np.percentile(benign_err, 99)),
        },
        "top10_shap_features": top10_shap,
    }
    with open(model_dir / "meta.json", "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)

    full_metrics = {
        "dataset": {
            "file": csv_path.name,
            "raw_rows": raw_rows,
            "deduplicated_rows": dedup_rows,
            "train_rows": int(len(X_train)),
            "test_rows": int(len(X_test)),
            "num_features": len(keep_cols),
        },
        "binary_xgboost": bin_metrics,
        "multiclass_xgboost": multi_metrics,
        "memory_autoencoder_roc_auc": ae_auc,
        "top10_shap_features": top10_shap,
    }
    metrics_path = logs_dir / "malmem_metrics.json"
    with open(metrics_path, "w", encoding="utf-8") as fh:
        json.dump(full_metrics, fh, indent=2)

    print(f"[Pipeline B] Models saved to {model_dir}")
    print(f"[Pipeline B] Metrics saved to {metrics_path}")
    return full_metrics


if __name__ == "__main__":
    train_malmem_pipeline()
