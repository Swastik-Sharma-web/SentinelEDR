"""
features/extractor.py
======================
Sliding-Window Behavioral Feature Extractor for SentinelEDR Phase 2.

For every TelemetryEvent ingested, BehavioralFeatureExtractor maintains
a 60-second per-process_guid state store and produces a 10-dimensional
NumPy feature vector aligned with Phase 3's IsolationForest model.

Feature vector layout (index → name)
--------------------------------------
  0  parent_child_suspicion_score
  1  cmdline_shannon_entropy
  2  cmdline_length
  3  suspicious_flag_bitmap
  4  outbound_conn_count
  5  uncommon_port_flag
  6  uncommon_network_binary_flag
  7  remote_thread_injection_flag
  8  file_create_burst_rate
  9  dns_query_shannon_entropy

Usage
-----
    extractor = BehavioralFeatureExtractor(window_seconds=60)
    for event in stream:
        vec, named = extractor.extract(event)
        # vec  → np.ndarray shape (10,)
        # named → dict[str, float]
"""

from __future__ import annotations

import math
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

import numpy as np

from telemetry.schema import TelemetryEvent

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

WINDOW_SECONDS: int = 60          # behavioural window per process_guid
BURST_WINDOW_SECONDS: int = 10    # file-create burst sub-window

STANDARD_PORTS = {80, 443, 53, 22, 3389, 8080, 8443, 25, 587, 110, 995}

# Executables that should NEVER make outbound connections under normal use.
# If we see them in EID-3 events they are extremely suspicious.
NON_NETWORK_BINARIES = {
    "notepad.exe", "calc.exe", "wordpad.exe", "mspaint.exe",
    "write.exe", "charmap.exe", "snippingtool.exe", "magnify.exe",
    "osk.exe", "narrator.exe", "regedit.exe", "taskmgr.exe",
}

# Parent → child suspicion weight matrix.
# Key: (parent_basename_lower, child_basename_lower) → weight [0.0 – 1.0]
# Higher weight = more suspicious.
_PARENT_CHILD_WEIGHTS: Dict[Tuple[str, str], float] = {
    # Office apps spawning scripting engines — classic macro attack
    ("winword.exe",  "powershell.exe"):  0.95,
    ("winword.exe",  "pwsh.exe"):        0.95,
    ("winword.exe",  "cmd.exe"):         0.85,
    ("winword.exe",  "wscript.exe"):     0.90,
    ("winword.exe",  "cscript.exe"):     0.90,
    ("winword.exe",  "mshta.exe"):       0.95,
    ("excel.exe",    "powershell.exe"):  0.95,
    ("excel.exe",    "cmd.exe"):         0.85,
    ("outlook.exe",  "powershell.exe"):  0.95,
    ("outlook.exe",  "cmd.exe"):         0.85,
    # PDF reader spawning processes
    ("acrord32.exe", "powershell.exe"):  0.90,
    ("acrord32.exe", "cmd.exe"):         0.80,
    # Browser spawning non-browser children
    ("chrome.exe",   "powershell.exe"):  0.80,
    ("firefox.exe",  "powershell.exe"):  0.80,
    # LotL binary chains
    ("cmd.exe",      "certutil.exe"):    0.75,
    ("cmd.exe",      "mshta.exe"):       0.80,
    ("cmd.exe",      "bitsadmin.exe"):   0.75,
    ("powershell.exe","certutil.exe"):   0.80,
    ("powershell.exe","mshta.exe"):      0.85,
    ("wscript.exe",  "powershell.exe"):  0.85,
    ("cscript.exe",  "powershell.exe"):  0.85,
    # Normal high-volume but benign spawns (low weight)
    ("explorer.exe", "chrome.exe"):      0.05,
    ("explorer.exe", "code.exe"):        0.05,
    ("services.exe", "svchost.exe"):     0.02,
    ("userinit.exe", "explorer.exe"):    0.02,
}
_DEFAULT_WEIGHT = 0.10   # unknown parent-child pairs


# ---------------------------------------------------------------------------
# Utility functions
# ---------------------------------------------------------------------------

def _now_ts() -> float:
    return datetime.now(timezone.utc).timestamp()


def _parse_ts(ts_str: str) -> float:
    """Convert ISO-8601 timestamp string to Unix epoch float."""
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        return dt.timestamp()
    except (ValueError, AttributeError):
        return _now_ts()


def shannon_entropy(s: str) -> float:
    """
    Compute Shannon entropy of string s (bits per character).
    Returns 0.0 for empty strings.
    High entropy (> 4.5) suggests Base64 / encrypted content.
    """
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def _basename(path: str) -> str:
    """Extract the executable basename, lowercased."""
    if not path:
        return ""
    return path.replace("\\", "/").split("/")[-1].lower()


def _suspicious_flag_count(cmdline: str) -> int:
    """
    Count the number of suspicious PowerShell / LotL flags in a command line.
    Each distinct flag increments the bitmap count by 1.
    """
    if not cmdline:
        return 0
    cl = cmdline.lower()
    flags = [
        r"-enc(odedcommand)?",
        r"-nop(rofile)?",
        r"-w(indowstyle)?\s+hid(den)?",
        r"-exec(utionpolicy)?\s+bypass",
        r"-urlcache",
        r"-split",
        r"downloadstring",
        r"iex\s*\(",
        r"invoke-expression",
        r"net\.webclient",
        r"bitstransfer",
    ]
    count = sum(1 for f in flags if re.search(f, cl))
    return count


# ---------------------------------------------------------------------------
# BehavioralFeatureExtractor
# ---------------------------------------------------------------------------

class BehavioralFeatureExtractor:
    """
    Maintains per-process_guid sliding-window state and extracts
    a 10-dimensional feature vector from each ingested TelemetryEvent.

    Parameters
    ----------
    window_seconds : int
        Duration of the sliding observation window (default 60 s).
    burst_window_seconds : int
        Sub-window for file-create burst rate (default 10 s).
    """

    def __init__(
        self,
        window_seconds: int = WINDOW_SECONDS,
        burst_window_seconds: int = BURST_WINDOW_SECONDS,
    ) -> None:
        self.window_seconds = window_seconds
        self.burst_window_seconds = burst_window_seconds
        # Per-guid history: list of (timestamp_float, TelemetryEvent)
        self._history: Dict[str, List[Tuple[float, TelemetryEvent]]] = defaultdict(list)

    # ------------------------------------------------------------------
    # State management
    # ------------------------------------------------------------------

    def _add_event(self, event: TelemetryEvent) -> None:
        """Append event to per-guid history and evict stale entries."""
        guid = event.process_guid or str(event.process_id)
        ts = _parse_ts(event.timestamp)
        self._history[guid].append((ts, event))
        # Evict entries outside the window
        cutoff = ts - self.window_seconds
        self._history[guid] = [(t, e) for t, e in self._history[guid] if t >= cutoff]

    def _window_events(self, guid: str) -> List[TelemetryEvent]:
        return [e for _, e in self._history.get(guid, [])]

    # ------------------------------------------------------------------
    # Individual feature computers
    # ------------------------------------------------------------------

    def _f0_parent_child_suspicion(self, event: TelemetryEvent) -> float:
        """Feature 0 — Parent→child suspicion weight."""
        if event.event_id != 1:
            return 0.0
        parent_b = _basename(event.parent_image or "")
        child_b = _basename(event.image or "")
        key = (parent_b, child_b)
        return _PARENT_CHILD_WEIGHTS.get(key, _DEFAULT_WEIGHT)

    def _f1_cmdline_entropy(self, event: TelemetryEvent) -> float:
        """Feature 1 — Shannon entropy of command_line."""
        return shannon_entropy(event.command_line or "")

    def _f2_cmdline_length(self, event: TelemetryEvent) -> float:
        """Feature 2 — Length of command_line (normalized at 1024 chars)."""
        return min(len(event.command_line or ""), 1024) / 1024.0

    def _f3_suspicious_flag_bitmap(self, event: TelemetryEvent) -> float:
        """Feature 3 — Count of suspicious CLI flags."""
        return float(_suspicious_flag_count(event.command_line or ""))

    def _f4_outbound_conn_count(self, guid: str) -> float:
        """Feature 4 — Number of EID-3 events in the sliding window."""
        events = self._window_events(guid)
        return float(sum(1 for e in events if e.event_id == 3))

    def _f5_uncommon_port_flag(self, event: TelemetryEvent) -> float:
        """Feature 5 — 1 if the destination port is non-standard."""
        if event.event_id != 3 or event.dest_port is None:
            return 0.0
        return 0.0 if event.dest_port in STANDARD_PORTS else 1.0

    def _f6_uncommon_network_binary(self, event: TelemetryEvent) -> float:
        """Feature 6 — 1 if a non-network binary opens an outbound socket."""
        if event.event_id != 3:
            return 0.0
        binary = _basename(event.image or "")
        return 1.0 if binary in NON_NETWORK_BINARIES else 0.0

    def _f7_remote_thread_injection(self, guid: str) -> float:
        """Feature 7 — 1 if EID-8 (CreateRemoteThread) is in the window."""
        events = self._window_events(guid)
        return 1.0 if any(e.event_id == 8 for e in events) else 0.0

    def _f8_file_create_burst_rate(self, guid: str, now_ts: float) -> float:
        """
        Feature 8 — Number of EID-11 (FileCreate) events in the last
        burst_window_seconds (indicator of ransomware encryption bursts).
        """
        cutoff = now_ts - self.burst_window_seconds
        history = self._history.get(guid, [])
        return float(
            sum(1 for ts, e in history if ts >= cutoff and e.event_id == 11)
        )

    def _f9_dns_query_entropy(self, event: TelemetryEvent) -> float:
        """Feature 9 — Shannon entropy of the DNS query name (DGA detection)."""
        if event.event_id != 22 or not event.query_name:
            return 0.0
        # Strip TLD and compute entropy on subdomain labels
        parts = event.query_name.rstrip(".").split(".")
        # Highest-entropy label is most indicative of DGA
        return max(shannon_entropy(p) for p in parts) if parts else 0.0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @staticmethod
    def get_feature_names() -> List[str]:
        """
        Return the ordered list of feature names.
        This is the single source of truth consumed by Phase 3 ML models,
        SHAP/XAI attributions, and the Phase 4 dashboard.
        """
        return [
            "parent_child_suspicion_score",
            "cmdline_shannon_entropy",
            "cmdline_length",
            "suspicious_flag_bitmap",
            "outbound_conn_count",
            "uncommon_port_flag",
            "uncommon_network_binary_flag",
            "remote_thread_injection_flag",
            "file_create_burst_rate",
            "dns_query_shannon_entropy",
        ]

    def extract(
        self, event: TelemetryEvent
    ) -> Tuple[np.ndarray, Dict[str, float]]:
        """
        Ingest an event and return its 10-feature vector.

        Returns
        -------
        vec   : np.ndarray, shape (10,), dtype float32
        named : Dict[str, float]  — human-readable feature→value mapping
        """
        # Update window state first
        self._add_event(event)
        guid = event.process_guid or str(event.process_id)
        now_ts = _parse_ts(event.timestamp)

        values = [
            self._f0_parent_child_suspicion(event),
            self._f1_cmdline_entropy(event),
            self._f2_cmdline_length(event),
            self._f3_suspicious_flag_bitmap(event),
            self._f4_outbound_conn_count(guid),
            self._f5_uncommon_port_flag(event),
            self._f6_uncommon_network_binary(event),
            self._f7_remote_thread_injection(guid),
            self._f8_file_create_burst_rate(guid, now_ts),
            self._f9_dns_query_entropy(event),
        ]

        vec = np.array(values, dtype=np.float32)
        named = dict(zip(self.get_feature_names(), values))
        return vec, named

    def flush_guid(self, guid: str) -> None:
        """Remove all state for a process_guid (called after process termination)."""
        self._history.pop(guid, None)

    def active_guids(self) -> List[str]:
        """Return all process GUIDs currently tracked in the state store."""
        return list(self._history.keys())
