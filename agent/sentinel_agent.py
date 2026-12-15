"""
agent/sentinel_agent.py
=======================
Lightweight Windows Endpoint Agent for SentinelEDR.

Monitors newly started Windows tasks via psutil (zero heavy ML deps!)
and streams them to your SentinelEDR Cloud Server. If the cloud AI
returns terminate=True, the agent terminates the rogue PID locally
and acknowledges containment back to the dashboard.
"""

from __future__ import annotations

import argparse
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Dict, Set, Tuple

import psutil

DEFAULT_SERVER = "https://swastik1333-sentineledr.hf.space"

SAFE_BASENAMES = frozenset(
    {
        "system",
        "registry",
        "memory compression",
        "idle",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "explorer.exe",
        "dwm.exe",
        "conhost.exe",
        "sihost.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "ctfmon.exe",
        "fontdrvhost.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "searchindexer.exe",
        "searchhost.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "windowsterminal.exe",
        "wt.exe",
        "python.exe",
        "python3.exe",
        "code.exe",
        "chrome.exe",
        "msedge.exe",
        "msedgewebview2.exe",
        "webviewhost.exe",
        "firefox.exe",
        "brave.exe",
        "opera.exe",
        "vivaldi.exe",
        "snippingtool.exe",
        "screenclippinghost.exe",
        "nitrosense.exe",
        "acerquickaccess.exe",
        "discord.exe",
        "spotify.exe",
        "steam.exe",
        "onedrive.exe",
        "teams.exe",
        "slack.exe",
        "zoom.exe",
        "ms-teams.exe",
        "widgets.exe",
        "widgetservice.exe",
        "backgroundtaskhost.exe",
        "applicationframehost.exe",
        "systemsettings.exe",
        "smartscreen.exe",
        "securityhealthsystray.exe",
        "securityhealthservice.exe",
        "mpcmdrun.exe",
        "msmpeng.exe",
        "dllhost.exe",
        "taskmgr.exe",
        "tiworker.exe",
        "trustedinstaller.exe",
        "wmiprvse.exe",
        "searchprotocolhost.exe",
        "searchfilterhost.exe",
        "mousocoreworker.exe",
        "usoclient.exe",
        "sppsvc.exe",
        "comppkgsrv.exe",
        "werfault.exe",
        "consent.exe",
        "sihclient.exe",
        "musnotification.exe",
        "upfc.exe",
        "devicecensus.exe",
        "pickerhost.exe",
        "sentinelagent.exe",
    }
)


def _basename(path: str) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").split("/")[-1].strip().lower()


def _is_safe_process(exe_path: str) -> bool:
    base = _basename(exe_path)
    if base in SAFE_BASENAMES:
        return True
    if base.startswith(("microsoftedge", "edgeupdate", "googleupdate")):
        return True
    low = (exe_path or "").lower()
    if base == "setup.exe" and (
        "\\program files" in low
        or "\\windows\\" in low
        or "\\edgeupdate\\" in low
    ):
        return True
    return False


def _utc_iso(epoch: float | None = None) -> str:
    if epoch:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
    return datetime.now(timezone.utc).isoformat()


def _post_json(url: str, payload: dict, session_id: str) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Session-Id": session_id,
            "User-Agent": "SentinelAgent/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run_agent(server_url: str, session_id: str, poll_interval: float = 0.4) -> None:
    server_url = server_url.rstrip("/")
    ingest_url = f"{server_url}/api/v1/ingest"
    ack_url = f"{server_url}/api/v1/agent-ack"

    print("=" * 64)
    print("  SentinelEDR — Live Windows Endpoint Agent")
    print(f"  Server     : {server_url}")
    print(f"  Session ID : {session_id}")
    print("  Status     : Monitoring NEW Windows tasks (Ctrl+C to stop)")
    print("=" * 64)

    seen_procs: Set[Tuple[int, float]] = set()
    pid_image_cache: Dict[int, str] = {}
    own_pid = os.getpid()

    for proc in psutil.process_iter(["pid", "name", "exe", "create_time"]):
        try:
            pid = proc.info["pid"]
            ctime = float(proc.info.get("create_time") or 0.0)
            seen_procs.add((pid, ctime))
            pid_image_cache[pid] = proc.info.get("exe") or proc.info.get("name") or ""
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    while True:
        for proc in psutil.process_iter(
            ["pid", "name", "exe", "cmdline", "ppid", "username", "create_time"]
        ):
            try:
                pid = proc.info["pid"]
                if pid == own_pid:
                    continue
                ctime = float(proc.info.get("create_time") or 0.0)
                key = (pid, ctime)
                if key in seen_procs:
                    continue
                seen_procs.add(key)

                name = proc.info.get("name") or ""
                exe = proc.info.get("exe") or name
                pid_image_cache[pid] = exe

                if _is_safe_process(exe):
                    continue

                cmdline_list = proc.info.get("cmdline") or []
                cmdline = " ".join(cmdline_list) if cmdline_list else exe
                ppid = int(proc.info.get("ppid") or 0)
                parent_img = pid_image_cache.get(ppid, "")
                user = proc.info.get("username") or ""
                guid = f"{{AGENT-{pid}-{int(ctime)}}}"

                event_payload = {
                    "timestamp": _utc_iso(ctime),
                    "event_id": 1,
                    "event_type": "ProcessCreate",
                    "process_id": pid,
                    "process_guid": guid,
                    "image": exe,
                    "command_line": cmdline,
                    "parent_process_id": ppid,
                    "parent_image": parent_img,
                    "user": user,
                }

                try:
                    res = _post_json(ingest_url, event_payload, session_id)
                    score = float(res.get("threat_score", 0.0))
                    if score >= 40.0:
                        print(f"[ALERT] PID={pid} ({_basename(exe)}) Score={score:.1f}/100")

                    if res.get("terminate"):
                        action_status = "CONTAINED"
                        try:
                            p = psutil.Process(pid)
                            p.terminate()
                            p.wait(timeout=3)
                            print(f"[TERMINATED] Killed rogue PID={pid} ({_basename(exe)})")
                        except psutil.NoSuchProcess:
                            action_status = "PROCESS_ALREADY_EXITED"
                        except psutil.AccessDenied:
                            action_status = "ACCESS_DENIED"
                            print(f"[DENIED] Need Admin to kill PID={pid} ({_basename(exe)})")
                        try:
                            _post_json(
                                ack_url,
                                {"process_guid": guid, "action_taken": action_status},
                                session_id,
                            )
                        except Exception:
                            pass
                except urllib.error.URLError as exc:
                    print(f"[NET] Server unreachable: {exc}")

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        time.sleep(poll_interval)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SentinelEDR Windows Endpoint Agent")
    parser.add_argument("--server", default=DEFAULT_SERVER, help="SentinelEDR server URL")
    parser.add_argument("--session", default="", help="Session ID from the web portal")
    args = parser.parse_args()

    sid = args.session.strip()
    if not sid:
        sid = input("Paste your Session ID from the SentinelEDR Web Portal: ").strip()
    if not sid:
        print("[ERROR] Session ID is required.")
        raise SystemExit(1)

    try:
        run_agent(args.server, sid)
    except KeyboardInterrupt:
        print("\n[*] SentinelAgent stopped.")
