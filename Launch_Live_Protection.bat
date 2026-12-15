@echo off
setlocal
cd /d "%~dp0"

title SentinelEDR — Autonomous Live Windows Protection (Auto-Terminate Active)
echo ============================================================================
echo   SentinelEDR — Autonomous Live Windows Protection
echo   * Watches NEW Windows tasks automatically via psutil
echo   * Terminates rogue non-allowlisted processes scoring ^>= 80
echo   * Critical OS ^& dev processes remain strictly protected
echo ============================================================================

if not exist ".\venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found at .\venv\Scripts\python.exe
    pause
    exit /b 1
)

set SENTINELEDR_LIVE_WATCH=1
set SENTINELEDR_DRY_RUN=0

start "" /b cmd /c "timeout /t 2 /nobreak >nul && start http://127.0.0.1:8000"
.\venv\Scripts\python.exe -m uvicorn api.server:app --host 127.0.0.1 --port 8000
