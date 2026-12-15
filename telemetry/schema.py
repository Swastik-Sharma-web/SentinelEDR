"""
telemetry/schema.py
===================
Canonical event schema shared across ALL SentinelEDR modules:
  - Telemetry Ingestion   (Phase 1)
  - Feature Engineering   (Phase 2)
  - ML Anomaly Engine     (Phase 3)
  - Containment & Logging (Phase 4)
  - SOC Dashboard         (Phase 4)

Design decisions:
  * Uses @dataclass for IDE auto-complete and type checking.
  * Optional fields default to None so Event ID 1 / 3 / 8
    parsers only populate the fields that apply to them.
  * `to_dict()` / `from_dict()` helpers enable JSON serialisation
    and DataFrame construction downstream.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional, Dict, Any


# ---------------------------------------------------------------------------
# TelemetryEvent — single normalised OS event
# ---------------------------------------------------------------------------

@dataclass
class TelemetryEvent:
    """
    A normalised, source-agnostic representation of a Sysmon telemetry event.

    Fields common to all event types
    ---------------------------------
    timestamp       : UTC ISO-8601 string when the event occurred.
    event_id        : Sysmon Event ID  (1 = ProcessCreate, 3 = NetworkConnect,
                                        8 = CreateRemoteThread).
    event_type      : Human-readable label derived from event_id.
    process_id      : Integer PID of the subject process.
    process_guid    : Sysmon GUID string — survives PID reuse across reboots.
    image           : Full path to the executable (e.g. C:\\Windows\\...).
    command_line    : Full command-line string as launched.
    user            : Domain\\Username of the process owner.
    is_simulated    : True when produced by mock_generator; False for live events.

    Event ID 1 — Process Create extras
    ------------------------------------
    parent_process_id  : PID of the spawning parent.
    parent_image       : Executable path of the parent.

    Event ID 3 — Network Connect extras
    -------------------------------------
    dest_ip            : Destination IPv4/IPv6 string.
    dest_port          : Destination port integer.
    protocol           : "tcp" | "udp".

    Event ID 8 — CreateRemoteThread extras
    ----------------------------------------
    target_process_id  : PID of the process being injected into.
    target_image       : Executable path of the injection target.
    """

    # ── Core fields (always present) ──────────────────────────────────────
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    event_id: int = 0
    event_type: str = "Unknown"
    process_id: int = 0
    process_guid: str = ""
    image: str = ""
    command_line: str = ""
    user: str = ""
    is_simulated: bool = False

    # ── Event ID 1 — Process Create ───────────────────────────────────────
    parent_process_id: Optional[int] = None
    parent_image: Optional[str] = None

    # ── Event ID 3 — Network Connect ──────────────────────────────────────
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    protocol: Optional[str] = None

    # ── Event ID 8 — CreateRemoteThread ───────────────────────────────────
    target_process_id: Optional[int] = None
    target_image: Optional[str] = None

    # ── Event ID 11 — FileCreate ──────────────────────────────────────────
    # Useful for detecting ransomware file-encryption bursts.
    target_filename: Optional[str] = None

    # ── Event ID 22 — DNSEvent ───────────────────────────────────────────
    # Useful for Domain Generation Algorithm (DGA) / DNS C2 detection.
    query_name: Optional[str] = None

    # ── Correlated chain metadata (Phase 2 Correlator) ───────────────────
    parent_process_guid: Optional[str] = None   # explicit parent GUID link
    chain_id: Optional[str] = None              # UUID of the attack chain
    sigma_matches: Optional[list] = None        # list of matched Sigma rule IDs

    # ── Downstream enrichment slots (Phases 2–4) ──────────────────────────
    # These are intentionally left None here; Feature Engineering fills them.
    threat_score: Optional[float] = None          # Phase 3: 0–100 risk score
    is_anomaly: Optional[bool] = None             # Phase 3: Isolation Forest verdict
    action_taken: Optional[str] = None            # Phase 4: "killed" | "dry_run" | None

    # ------------------------------------------------------------------
    # Serialisation helpers
    # ------------------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        """Return a plain dict suitable for JSON / pandas DataFrame."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TelemetryEvent":
        """Reconstruct a TelemetryEvent from a plain dict (e.g. from JSON)."""
        # Only pass keys that exist in the dataclass to avoid TypeError.
        valid_fields = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        return cls(**filtered)

    # ------------------------------------------------------------------
    # Convenience display
    # ------------------------------------------------------------------

    def __str__(self) -> str:
        sim_tag = "[SIM]" if self.is_simulated else "[LIVE]"
        score_tag = (
            f" | Score={self.threat_score:.1f}" if self.threat_score is not None else ""
        )
        return (
            f"{sim_tag} {self.timestamp}  EID={self.event_id:<2}  "
            f"PID={self.process_id:<6}  {self.image:<45}  "
            f"CMD={self.command_line[:60]!r}{score_tag}"
        )


# ---------------------------------------------------------------------------
# Event-type label map — single source of truth used by all parsers
# ---------------------------------------------------------------------------

EVENT_TYPE_MAP: Dict[int, str] = {
    1: "ProcessCreate",
    3: "NetworkConnect",
    8: "CreateRemoteThread",
    11: "FileCreate",
    22: "DNSEvent",
}


def label_event(event_id: int) -> str:
    """Return the human-readable event type string for a given Sysmon Event ID."""
    return EVENT_TYPE_MAP.get(event_id, f"UnknownEID_{event_id}")
