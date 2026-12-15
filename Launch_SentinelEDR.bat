@echo off
setlocal
cd /d "%~dp0"

title SentinelEDR — Enterprise Tier-3 SOC Console (DRY_RUN=True)
echo ============================================================================
echo   SentinelEDR v4.1 — Enterprise Tier-3 SOC Console (DRY_RUN = True)
echo ============================================================================

if not exist ".\venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found at .\venv\Scripts\python.exe
    pause
    exit /b 1
)

if not exist ".\data\sentineledr.db" (
    echo [1/2] Seeding SQLite Forensic Vault with 30 mock events ^(--dry-run^)...
    .\venv\Scripts\python.exe main.py --mode mock --events 30 --dry-run
    if errorlevel 1 (
        echo [ERROR] Failed to seed SQLite database.
        pause
        exit /b 1
    )
) else (
    echo [1/2] Existing SQLite Forensic Vault found at .\data\sentineledr.db
)

echo [2/2] Starting FastAPI + WebSockets + React SOC Console on http://127.0.0.1:8000
echo       Close this window or press Ctrl+C to terminate all services cleanly.
echo ============================================================================

start "" /b cmd /c "timeout /t 2 /nobreak >nul && start http://127.0.0.1:8000"
.\venv\Scripts\python.exe -m uvicorn api.server:app --host 127.0.0.1 --port 8000
