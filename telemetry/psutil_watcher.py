"""
telemetry/psutil_watcher.py
===========================
Autonomous, zero-admin Windows Process & Network Watcher using psutil.

Polls live OS processes every `poll_interval` seconds, detects newly spawned
Windows tasks (and suspicious outbound sockets), and yields normalised
`TelemetryEvent(is_simulated=False)` objects with real OS PIDs.
"""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from typing import Dict, Generator, Set, Tuple

import psutil

from telemetry.schema import TelemetryEvent, label_event

# Processes that are core Windows desktop/shell/browser infrastructure and should
# never be flagged or terminated by the lightweight psutil watcher.
_SAFE_SYSTEM_BASENAMES = frozenset(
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
        "git.exe",
        "node.exe",
        "antigravity.exe",
        "language_server_windows_x64.exe",
    }
)

_STANDARD_PORTS = {80, 443, 53, 22, 3389, 8080, 8443}


def _basename(path: str) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").split("/")[-1].strip().lower()


def _is_safe_process(exe_path: str) -> bool:
    base = _basename(exe_path)
    if base in _SAFE_SYSTEM_BASENAMES:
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


def stream_psutil_events(
    poll_interval: float = 0.4,
    stop_event=None,
) -> Generator[TelemetryEvent, None, None]:
    """
    Watch live Windows tasks via psutil and yield TelemetryEvent objects
    for newly started processes (EID 1) and non-standard outbound sockets (EID 3).
    """
    seen_procs: Set[Tuple[int, float]] = set()
    seen_conns: Set[Tuple[int, str, int]] = set()
    pid_image_cache: Dict[int, str] = {}
    own_pid = os.getpid()

    # Baseline snapshot of already-running processes so we only react to NEW tasks
    for proc in psutil.process_iter(["pid", "name", "exe", "create_time"]):
        try:
            pid = proc.info["pid"]
            ctime = float(proc.info.get("create_time") or 0.0)
            seen_procs.add((pid, ctime))
            pid_image_cache[pid] = proc.info.get("exe") or proc.info.get("name") or ""
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    while stop_event is None or not stop_event.is_set():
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
                guid = f"{{LIVE-{pid}-{int(ctime)}}}"

                yield TelemetryEvent(
                    timestamp=_utc_iso(ctime),
                    event_id=1,
                    event_type=label_event(1),
                    process_id=pid,
                    process_guid=guid,
                    image=exe,
                    command_line=cmdline,
                    parent_process_id=ppid,
                    parent_image=parent_img,
                    user=user,
                    is_simulated=False,
                )

                # Check outbound TCP connections for this new process
                try:
                    for conn in proc.net_connections(kind="tcp"):
                        if conn.raddr and conn.raddr.port not in _STANDARD_PORTS:
                            ckey = (pid, conn.raddr.ip, conn.raddr.port)
                            if ckey not in seen_conns:
                                seen_conns.add(ckey)
                                yield TelemetryEvent(
                                    timestamp=_utc_iso(),
                                    event_id=3,
                                    event_type=label_event(3),
                                    process_id=pid,
                                    process_guid=guid,
                                    image=exe,
                                    command_line=cmdline,
                                    user=user,
                                    dest_ip=conn.raddr.ip,
                                    dest_port=conn.raddr.port,
                                    protocol="tcp",
                                    is_simulated=False,
                                )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        time.sleep(poll_interval)
