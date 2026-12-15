---
title: SentinelEDR
emoji: 🛡️
colorFrom: purple
colorTo: indigo
sdk: gradio
app_file: app.py
app_port: 7860
pinned: false
---

# 🛡️ SentinelEDR: Behavioral Process Integrity Guard & Real-Time Anomaly Engine

**SentinelEDR** is a full-stack Endpoint Detection and Response (EDR) platform built in Python. Traditional signature-based antivirus fails against zero-day exploits, fileless malware, and Living-off-the-Land (LotL) binaries (`powershell.exe`, `certutil.exe`). SentinelEDR captures OS-level process, network, file, DNS, and thread-injection telemetry, evaluates it through a **3-Tier Detection Pipeline** (Sigma v2.1 rules + Dual-Pipeline ML + NetworkX Attack-Chain Correlation), explains alerts with **SHAP**, and provides a **4-Tab Dark-Mode SOC Command Center** with safe `DRY_RUN` containment.

---

## 🏗️ 3-Tier Detection Architecture

```mermaid
flowchart LR
    subgraph T0["Telemetry Layer (Phase 1)"]
        S["Live Windows Sysmon<br/>(EID 1, 3, 8, 11, 22)"]
        M["Safe Mock Generator<br/>(Multi-Stage Chains)"]
    end

    subgraph T1["Detection & Feature Layer (Phases 2–3)"]
        SIG["Sigma v2.1 Engine<br/>(5 MITRE ATT&CK Rules)"]
        FE["Sliding-Window Extractor<br/>(10 Behavioral Features)"]
        PA["Pipeline A: Sysmon Ensemble<br/>(Isolation Forest + PyTorch AE)"]
        PB["Pipeline B: Memory Forensics<br/>(CIC-MalMem-2022 XGBoost + AE)"]
        SHAP["SHAP TreeExplainer<br/>(Triggered at Score >= 40)"]
        COR["NetworkX Attack-Chain<br/>Correlator (DiGraph)"]
    end

    subgraph T2["Response, Vault & SOC UI (Phase 4)"]
        RESP["ActiveResponder<br/>(DRY_RUN + OS Allowlist)"]
        DB[("SQLite WAL Vault<br/>data/sentineledr.db")]
        API["FastAPI Backend<br/>(REST API :8000)"]
        UI["4-Tab Streamlit + Plotly<br/>SOC Command Center (:8501)"]
    end

    S --> SIG & FE
    M --> SIG & FE
    SIG --> COR
    FE --> PA --> SHAP
    PA --> COR
    PB --> SHAP
    SHAP --> RESP
    COR --> DB
    RESP --> DB
    DB --> API --> UI
```

---

## 📊 Verified Benchmarks

All numbers below are directly measured and persisted in [`logs/benchmark_metrics.json`](logs/benchmark_metrics.json) and [`logs/malmem_metrics.json`](logs/malmem_metrics.json):

| Pipeline | Task / Dataset | Metric | Verified Result |
|---|---|---|---|
| **Pipeline A** (Sysmon Ensemble) | 200 Unseen Benign + 40 Attack Events | **Recall** | **92.50%** (37/40 TP) |
| **Pipeline A** (Sysmon Ensemble) | 200 Unseen Benign Events | **False Positive Rate** | **2.50%** (5/200 FP) |
| **Pipeline A** (Sysmon Ensemble) | Single-Event End-to-End Inference | **Avg / P95 Latency** | **2.95 ms / 4.57 ms** |
| **Pipeline B** (CIC-MalMem-2022) | Binary Classification (`Benign` vs `Malware`, 11,613 test rows) | **Accuracy / ROC-AUC** | **100.00% / 1.0000** |
| **Pipeline B** (CIC-MalMem-2022) | 4-Class Family (`Benign`, `Ransomware`, `Spyware`, `Trojan`) | **Accuracy / Macro-F1** | **88.18% / 0.8209** |
| **Pipeline B** (CIC-MalMem-2022) | Benign-Trained Memory Autoencoder | **Unsupervised ROC-AUC** | **0.9990** |

> **Data Hygiene:** `Obfuscated-MalMem2022.csv` (58,596 rows) is deduplicated (`534` exact duplicates removed → `58,062` rows) **before** a stratified 80/20 split, zero-variance columns are dropped on `X_train` only, and `StandardScaler` is fit strictly on `X_train`.

---

## 🛡️ Built-In Safety Architecture

- **`DRY_RUN = True` Hard Default:** [`defense/responder.py`](defense/responder.py) simulates containment (`SIMULATED_CONTAINMENT`) and captures a Pre-Kill Forensic Snapshot without touching any OS process.
- **Immutable Critical OS Allowlist:** Core Windows and developer processes (`System`, `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `svchost.exe`, `explorer.exe`, `python.exe`, `Code.exe`) are protected even if `DRY_RUN=False` is explicitly passed.
- **Simulated Event Guard:** Events marked `is_simulated=True` never invoke `psutil` termination.

---

## 🚀 Setup, Training & One-Click Demo

### 1. Create Virtual Environment & Install Dependencies (CPU-Only PyTorch)
```powershell
python3 -m venv venv
.\venv\Scripts\python.exe -m pip install --upgrade pip
.\venv\Scripts\python.exe -m pip install torch --index-url https://download.pytorch.org/whl/cpu
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Train Models & Run Benchmarks
```powershell
.\venv\Scripts\python.exe ml\train_sysmon_ensemble.py
.\venv\Scripts\python.exe ml\train_malmem_classifier.py
.\venv\Scripts\python.exe tests\benchmark_suite.py
```

### 3. Run Full Automated Test Suite
```powershell
.\venv\Scripts\python.exe -m pytest -v
```

### 4. Launch Professor Demo (One-Click Script)
```powershell
.\scripts\launch_demo.ps1
```
This seeds `data/sentineledr.db` with 30 mixed events (`--dry-run`), starts FastAPI on `http://127.0.0.1:8000`, and opens the 4-Tab Streamlit SOC Command Center on `http://localhost:8501`.
