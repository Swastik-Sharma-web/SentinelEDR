"""
telemetry/sysmon_listener.py
============================
Live Windows Sysmon event listener.

Subscribes to `Microsoft-Windows-Sysmon/Operational` via the
`win32evtlog` API (pywin32) and yields normalised `TelemetryEvent`
objects in real time.

Supported Sysmon Event IDs
---------------------------
  1  — Process Create
  3  — Network Connect
  8  — CreateRemoteThread

Usage
-----
Run as ADMINISTRATOR (Sysmon requires elevated privileges):

    python -m telemetry.sysmon_listener

Or import and consume the generator in another module:

    from telemetry.sysmon_listener import stream_sysmon_events
    for event in stream_sysmon_events():
        process(event)

Requirements
------------
  pip install pywin32
  Sysmon must be installed and running on this host.
  Download: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

Error handling
--------------
  * Missing pywin32  → ImportError with install hint.
  * Not Administrator → PermissionError with clear message.
  * Sysmon not installed → RuntimeError with install link.
  * XML parse errors   → logged to stderr, event skipped.
"""

from __future__ import annotations

import sys
import time
import ctypes
import logging
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Generator, Optional, Dict

from telemetry.schema import TelemetryEvent, label_event

# ---------------------------------------------------------------------------
# Module-level logger
# ---------------------------------------------------------------------------
log = logging.getLogger(__name__)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)

# ---------------------------------------------------------------------------
# Sysmon channel name
# ---------------------------------------------------------------------------
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SUPPORTED_EVENT_IDS = {1, 3, 8, 11, 22}
POLL_INTERVAL_SECONDS = 0.5   # how often to poll when no new events arrive


# ---------------------------------------------------------------------------
# Privilege check
# ---------------------------------------------------------------------------

def _is_admin() -> bool:
    """Return True if the current process has Administrator privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0  # type: ignore[attr-defined]
    except AttributeError:
        # Non-Windows — this module shouldn't run, but let it fail gracefully.
        return False


# ---------------------------------------------------------------------------
# XML helpers
# ---------------------------------------------------------------------------

# Sysmon XML namespace used in Windows Event Log XML
_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _get_field(root: ET.Element, field_name: str) -> str:
    """
    Extract a named <Data> value from Sysmon event XML.

    Sysmon EventData looks like:
      <EventData>
        <Data Name="ProcessId">1234</Data>
        ...
      </EventData>
    """
    xpath = f'.//e:EventData/e:Data[@Name="{field_name}"]'
    el = root.find(xpath, _NS)
    if el is not None and el.text:
        return el.text.strip()
    return ""


def _safe_int(value: str, default: int = 0) -> int:
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


def _parse_timestamp(ts_str: str) -> str:
    """
    Normalise Sysmon UTC timestamp to ISO-8601 with timezone info.
    Sysmon format: '2024-07-15 14:23:01.123'
    """
    if not ts_str:
        return datetime.now(timezone.utc).isoformat()
    try:
        # Try parsing with microseconds
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(ts_str, fmt)
                return dt.replace(tzinfo=timezone.utc).isoformat()
            except ValueError:
                continue
    except Exception:
        pass
    return ts_str  # return raw if parsing fails


# ---------------------------------------------------------------------------
# Per-event-ID parsers
# ---------------------------------------------------------------------------

def _parse_event1(root: ET.Element) -> Dict:
    """Event ID 1 — Process Create"""
    return {
        "timestamp":         _parse_timestamp(_get_field(root, "UtcTime")),
        "process_guid":      _get_field(root, "ProcessGuid"),
        "process_id":        _safe_int(_get_field(root, "ProcessId")),
        "image":             _get_field(root, "Image"),
        "command_line":      _get_field(root, "CommandLine"),
        "user":              _get_field(root, "User"),
        "parent_process_id": _safe_int(_get_field(root, "ParentProcessId")),
        "parent_image":      _get_field(root, "ParentImage"),
    }


def _parse_event3(root: ET.Element) -> Dict:
    """Event ID 3 — Network Connect"""
    return {
        "timestamp":    _parse_timestamp(_get_field(root, "UtcTime")),
        "process_guid": _get_field(root, "ProcessGuid"),
        "process_id":   _safe_int(_get_field(root, "ProcessId")),
        "image":        _get_field(root, "Image"),
        "protocol":     _get_field(root, "Protocol").lower(),
        "dest_ip":      _get_field(root, "DestinationIp"),
        "dest_port":    _safe_int(_get_field(root, "DestinationPort")),
    }


def _parse_event8(root: ET.Element) -> Dict:
    """Event ID 8 — CreateRemoteThread"""
    return {
        "timestamp":        _parse_timestamp(_get_field(root, "UtcTime")),
        "process_guid":     _get_field(root, "SourceProcessGuid"),
        "process_id":       _safe_int(_get_field(root, "SourceProcessId")),
        "image":            _get_field(root, "SourceImage"),
        "target_process_id": _safe_int(_get_field(root, "TargetProcessId")),
        "target_image":     _get_field(root, "TargetImage"),
    }


def _parse_event11(root: ET.Element) -> Dict:
    """Event ID 11 — FileCreate"""
    return {
        "timestamp":       _parse_timestamp(_get_field(root, "UtcTime")),
        "process_guid":    _get_field(root, "ProcessGuid"),
        "process_id":      _safe_int(_get_field(root, "ProcessId")),
        "image":           _get_field(root, "Image"),
        "target_filename": _get_field(root, "TargetFilename"),
    }


def _parse_event22(root: ET.Element) -> Dict:
    """Event ID 22 — DNSEvent"""
    return {
        "timestamp":    _parse_timestamp(_get_field(root, "UtcTime")),
        "process_guid": _get_field(root, "ProcessGuid"),
        "process_id":   _safe_int(_get_field(root, "ProcessId")),
        "image":        _get_field(root, "Image"),
        "query_name":   _get_field(root, "QueryName"),
    }


_PARSERS = {1: _parse_event1, 3: _parse_event3, 8: _parse_event8,
            11: _parse_event11, 22: _parse_event22}


# ---------------------------------------------------------------------------
# XML → TelemetryEvent converter
# ---------------------------------------------------------------------------

def _xml_to_event(event_xml: str) -> Optional[TelemetryEvent]:
    """
    Parse a raw Sysmon XML string into a TelemetryEvent.
    Returns None if the event ID is not supported or parsing fails.
    """
    try:
        root = ET.fromstring(event_xml)
    except ET.ParseError as exc:
        log.warning("XML parse error — skipping event: %s", exc)
        return None

    # Read the EventID from <System><EventID>
    eid_el = root.find("e:System/e:EventID", _NS)
    if eid_el is None or not eid_el.text:
        return None

    event_id = _safe_int(eid_el.text)
    if event_id not in SUPPORTED_EVENT_IDS:
        return None

    parser = _PARSERS[event_id]
    try:
        fields = parser(root)
    except Exception as exc:
        log.warning("Field parse error (EID %d) — %s", event_id, exc)
        return None

    return TelemetryEvent(
        event_id=event_id,
        event_type=label_event(event_id),
        is_simulated=False,
        **fields,
    )


# ---------------------------------------------------------------------------
# Main streaming generator
# ---------------------------------------------------------------------------

def stream_sysmon_events(
    poll_interval: float = POLL_INTERVAL_SECONDS,
) -> Generator[TelemetryEvent, None, None]:
    """
    Infinite generator that yields live TelemetryEvent objects from Sysmon.

    Parameters
    ----------
    poll_interval : float
        Seconds to sleep between polling cycles when no events are waiting.

    Raises
    ------
    ImportError     — pywin32 not installed.
    PermissionError — Script not running as Administrator.
    RuntimeError    — Sysmon channel not found (Sysmon not installed/running).
    """
    # ── Dependency check ──────────────────────────────────────────────────
    try:
        import win32evtlog          # noqa: F401
        import win32evtlogutil      # noqa: F401
        import win32con             # noqa: F401
        import pywintypes           # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "pywin32 is required for live Sysmon telemetry.\n"
            "Install it with:  pip install pywin32\n"
            f"Original error: {exc}"
        ) from exc

    # Re-import with names bound for use inside the function
    import win32evtlog
    import win32con
    import pywintypes

    # ── Privilege check ───────────────────────────────────────────────────
    if not _is_admin():
        raise PermissionError(
            "SentinelEDR Sysmon listener requires Administrator privileges.\n"
            "Please re-run this script from an elevated Command Prompt or PowerShell."
        )

    # ── Open the Sysmon event log channel ─────────────────────────────────
    log.info("Opening Sysmon channel: %s", SYSMON_CHANNEL)
    try:
        hand = win32evtlog.OpenEventLog(None, SYSMON_CHANNEL)
    except pywintypes.error as exc:
        # Error 1168 = Element not found — channel doesn't exist
        if exc.winerror == 1168:
            raise RuntimeError(
                "Sysmon event channel not found.\n"
                "Ensure Sysmon is installed and running:\n"
                "  https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon\n"
                "Install command (run as Admin):  sysmon64.exe -accepteula -i"
            ) from exc
        raise

    flags = (
        win32evtlog.EVENTLOG_FORWARDS_READ
        | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    )

    # Seek to the END of the log so we only process NEW events
    total = win32evtlog.GetNumberOfEventLogRecords(hand)
    log.info("Existing records in Sysmon log: %d — listening for NEW events...", total)

    # Fast-forward to the end by reading and discarding existing records
    while True:
        events = win32evtlog.ReadEventLog(hand, flags, 0)
        if not events:
            break

    log.info("Real-time Sysmon listener active. Waiting for events...")

    # ── Polling loop ──────────────────────────────────────────────────────
    while True:
        try:
            raw_events = win32evtlog.ReadEventLog(hand, flags, 0)
        except pywintypes.error as exc:
            log.error("ReadEventLog error: %s — retrying in 2 s", exc)
            time.sleep(2)
            continue

        if not raw_events:
            time.sleep(poll_interval)
            continue

        for raw in raw_events:
            # Render as XML for structured parsing
            try:
                xml_str = win32evtlogutil.SafeFormatMessage(raw, SYSMON_CHANNEL)
            except Exception:
                # Fallback: use the StringInserts directly rendered as XML-like text
                # For robust production use, win32evtlog.EvtRenderEventXml is preferred
                # but requires Vista+ APIs; this keeps compatibility simple.
                xml_str = ""

            # Preferred path: use EvtRender if available (Vista+)
            try:
                import win32evtlog as _w32
                # EvtRenderEventXml is part of the newer EVT API
                evt_xml = _w32.EvtRenderEventXml(raw) if hasattr(_w32, "EvtRenderEventXml") else None
                if evt_xml:
                    xml_str = evt_xml
            except Exception:
                pass

            if not xml_str:
                continue

            evt = _xml_to_event(xml_str)
            if evt is not None:
                log.debug("Event received: %s", evt)
                yield evt


# ---------------------------------------------------------------------------
# Standalone test entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=" * 70)
    print("  SentinelEDR — Live Sysmon Listener  (Phase 1)")
    print("  Listening on:", SYSMON_CHANNEL)
    print("  Supported EIDs: 1 (ProcessCreate), 3 (NetworkConnect), 8 (RemoteThread)")
    print("  Press Ctrl+C to stop.")
    print("=" * 70)

    try:
        for telemetry_event in stream_sysmon_events():
            print(telemetry_event)
    except KeyboardInterrupt:
        print("\n[*] Listener stopped by user.")
    except (ImportError, PermissionError, RuntimeError) as e:
        print(f"\n[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
