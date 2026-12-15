"""
defense/responder.py
====================
Safe Active Containment & Pre-Kill Forensic Snapshot Engine for SentinelEDR Phase 4.

Safety Guarantees:
  1. DRY_RUN = True is the hard default everywhere.
  2. Immutable CRITICAL_OS_ALLOWLIST protects core Windows and developer
     processes (even if DRY_RUN=False is manually passed).
  3. Simulated events (event.is_simulated=True) NEVER touch any real OS process.
  4. When threat_score >= containment_threshold (default 80.0), a structured
     Pre-Kill Forensic Snapshot is captured and persisted to SQLite.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import psutil

from storage.database import ForensicDatabase
from telemetry.schema import TelemetryEvent

log = logging.getLogger(__name__)

# Immutable Critical OS & Dev Allowlist (case-insensitive basename matching)
CRITICAL_OS_ALLOWLIST: frozenset[str] = frozenset(
    {
        "system",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "explorer.exe",
        "python.exe",
        "code.exe",
    }
)


def _basename(image_path: str) -> str:
    if not image_path:
        return ""
    return image_path.replace("\\", "/").split("/")[-1].strip().lower()


class ActiveResponder:
    """
    Evaluates high-severity detections, captures Pre-Kill Forensic Snapshots,
    and performs safe (DRY_RUN by default) containment.
    """

    def __init__(
        self,
        dry_run: bool = True,
        containment_threshold: float = 80.0,
        db: Optional[ForensicDatabase] = None,
    ) -> None:
        self.dry_run = dry_run
        self.containment_threshold = containment_threshold
        self.db = db

    @staticmethod
    def is_allowlisted(image_path: str) -> bool:
        """Return True if the binary is protected by the immutable OS allowlist."""
        return _basename(image_path) in CRITICAL_OS_ALLOWLIST

    def _build_snapshot(
        self,
        event: TelemetryEvent,
        detection_result: Dict[str, Any],
        sigma_matches: Optional[List[Any]],
        action_taken: str,
    ) -> Dict[str, Any]:
        sigma_titles: List[str] = []
        mitre_tags: List[str] = []
        for m in sigma_matches or []:
            if hasattr(m, "title"):
                sigma_titles.append(m.title)
                mitre_tags.extend(getattr(m, "mitre_tags", []))
            elif isinstance(m, str):
                sigma_titles.append(m)

        return {
            "snapshot_id": str(uuid.uuid4()),
            "timestamp": event.timestamp or datetime.now(timezone.utc).isoformat(),
            "process_id": event.process_id,
            "process_guid": event.process_guid,
            "image": event.image,
            "command_line": event.command_line,
            "parent_image": event.parent_image or "",
            "threat_score": float(detection_result.get("threat_score", 0.0)),
            "sigma_rules": sigma_titles,
            "mitre_tags": list(dict.fromkeys(mitre_tags)),
            "shap_top3": detection_result.get("top_3_features", []),
            "action_taken": action_taken,
            "dry_run": self.dry_run or bool(event.is_simulated),
        }

    def respond(
        self,
        event: TelemetryEvent,
        detection_result: Dict[str, Any],
        sigma_matches: Optional[List[Any]] = None,
    ) -> Dict[str, Any]:
        """
        Decide containment action for a scored TelemetryEvent.
        Never terminates allowlisted processes or simulated events, and
        respects DRY_RUN=True by default.
        """
        score = float(detection_result.get("threat_score", 0.0))
        if score < self.containment_threshold:
            return {
                "contained": False,
                "action_taken": None,
                "snapshot": None,
                "reason": "below_threshold",
            }

        # 1. Immutable Critical OS Allowlist check
        if self.is_allowlisted(event.image):
            action = "ALLOWLIST_PROTECTED"
            event.action_taken = action
            snapshot = self._build_snapshot(event, detection_result, sigma_matches, action)
            if self.db is not None:
                self.db.insert_snapshot(snapshot)
            log.warning(
                "[ALLOWLIST] Blocked containment on protected process %s (PID=%s, Score=%.1f)",
                event.image,
                event.process_id,
                score,
            )
            return {
                "contained": False,
                "action_taken": action,
                "snapshot": snapshot,
                "reason": "allowlist_protected",
            }

        # 2. Enforce DRY_RUN or simulated-event safety
        if self.dry_run or event.is_simulated:
            action = "SIMULATED_CONTAINMENT"
            event.action_taken = action
            snapshot = self._build_snapshot(event, detection_result, sigma_matches, action)
            if self.db is not None:
                self.db.insert_snapshot(snapshot)
            log.info(
                "[DRY_RUN] Simulated containment for %s (PID=%s, Score=%.1f)",
                event.image,
                event.process_id,
                score,
            )
            return {
                "contained": True,
                "action_taken": action,
                "snapshot": snapshot,
                "reason": "dry_run_mode",
            }

        # 3. Live containment path (only reachable for non-simulated, non-allowlisted, dry_run=False)
        action = "CONTAINED"
        try:
            proc = psutil.Process(event.process_id)
            proc.terminate()
            proc.wait(timeout=3)
        except psutil.NoSuchProcess:
            action = "PROCESS_ALREADY_EXITED"
        except psutil.AccessDenied:
            action = "ACCESS_DENIED"
        except Exception as exc:
            log.error("Containment error for PID %s: %s", event.process_id, exc)
            action = "CONTAINMENT_ERROR"

        event.action_taken = action
        snapshot = self._build_snapshot(event, detection_result, sigma_matches, action)
        if self.db is not None:
            self.db.insert_snapshot(snapshot)

        return {
            "contained": action == "CONTAINED",
            "action_taken": action,
            "snapshot": snapshot,
            "reason": "live_containment",
        }
