"""
detection/sigma_engine.py
==========================
Lightweight Sigma Rule Engine aligned with Sigma Specification v2.1.0.

Loads YAML rule files from a rules directory, compiles each rule's
detection section into an evaluable condition tree, and matches
TelemetryEvent objects at runtime.

Supported detection modifiers
-------------------------------
  contains     — field value contains substring (case-insensitive)
  startswith   — field value starts with string
  endswith     — field value ends with string
  re           — field value matches a Python regex (re.search)
  (plain)      — exact equality check (case-insensitive)

Supported condition operators
-------------------------------
  <group>              — all items in the named selection group must match (AND)
  <group1> and <group2>
  <group1> or  <group2>
  not <group>
  1 of them            — at least one selection group matches

MITRE ATT&CK tagging
----------------------
  Rules carry `tags:` lists such as `attack.t1059.001`.
  SigmaMatch.mitre_tags surfaces these for the correlator.

Usage
-----
    from detection.sigma_engine import SigmaEngine
    engine = SigmaEngine("rules/")
    for event in event_stream():
        matches = engine.evaluate(event)
        for m in matches:
            print(m.rule_id, m.title, m.mitre_tags, m.severity)
"""

from __future__ import annotations

import logging
import re
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from telemetry.schema import TelemetryEvent

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Sigma field → TelemetryEvent attribute mapping
# ---------------------------------------------------------------------------
# Maps Sigma's canonical field names to our dataclass attribute names.
_FIELD_MAP: Dict[str, str] = {
    # Process fields
    "Image":            "image",
    "CommandLine":      "command_line",
    "User":             "user",
    "ParentImage":      "parent_image",
    "ParentCommandLine":"command_line",   # approximation for parent cmdline
    # Network fields
    "DestinationIp":    "dest_ip",
    "DestinationPort":  "dest_port",
    "Protocol":         "protocol",
    # Thread injection
    "SourceImage":      "image",
    "TargetImage":      "target_image",
    # File create
    "TargetFilename":   "target_filename",
    # DNS
    "QueryName":        "query_name",
    # Generic
    "EventID":          "event_id",
}


def _resolve_field(event: TelemetryEvent, sigma_field: str) -> Optional[Any]:
    """Return the event attribute value for a Sigma field name, or None."""
    attr = _FIELD_MAP.get(sigma_field)
    if attr is None:
        return None
    return getattr(event, attr, None)


# ---------------------------------------------------------------------------
# Condition evaluators
# ---------------------------------------------------------------------------

def _apply_modifier(value: Any, modifier: str, pattern: Any) -> bool:
    """Apply a single Sigma modifier check."""
    if value is None:
        return False
    val_str = str(value).lower()

    if modifier == "contains":
        return str(pattern).lower() in val_str
    elif modifier == "startswith":
        return val_str.startswith(str(pattern).lower())
    elif modifier == "endswith":
        return val_str.endswith(str(pattern).lower())
    elif modifier == "re":
        return bool(re.search(str(pattern), str(value), re.IGNORECASE))
    else:
        # Plain equality
        return val_str == str(pattern).lower()


def _evaluate_selection(event: TelemetryEvent, selection: Dict[str, Any]) -> bool:
    """
    Evaluate a single Sigma selection dict against an event.
    All keys in the selection must match (AND semantics).
    When a key maps to a list, ANY item in the list matching counts (OR).
    """
    for raw_key, patterns in selection.items():
        # Parse "FieldName|modifier" or plain "FieldName"
        if "|" in raw_key:
            field_name, modifier = raw_key.split("|", 1)
        else:
            field_name, modifier = raw_key, ""

        value = _resolve_field(event, field_name)

        # Normalise patterns to list
        if not isinstance(patterns, list):
            patterns = [patterns]

        # At least one pattern must match (OR within a field)
        field_matched = any(
            _apply_modifier(value, modifier, pat) for pat in patterns
        )
        if not field_matched:
            return False   # AND across all keys

    return True


# ---------------------------------------------------------------------------
# Sigma Match result
# ---------------------------------------------------------------------------

@dataclass
class SigmaMatch:
    """A single rule-match result returned by SigmaEngine.evaluate()."""
    rule_id: str
    title: str
    severity: str                      # informational / low / medium / high / critical
    mitre_tags: List[str] = field(default_factory=list)
    description: str = ""
    matched_selections: List[str] = field(default_factory=list)

    def __str__(self) -> str:
        tags = ", ".join(self.mitre_tags) if self.mitre_tags else "—"
        return (
            f"[SIGMA MATCH] {self.severity.upper():<12} | "
            f"{self.title:<55} | MITRE: {tags}"
        )


# ---------------------------------------------------------------------------
# Compiled rule
# ---------------------------------------------------------------------------

@dataclass
class _CompiledRule:
    rule_id: str
    title: str
    severity: str
    mitre_tags: List[str]
    description: str
    # Parsed selection groups: name → dict of field:patterns
    selections: Dict[str, Dict[str, Any]]
    # Raw condition string from the rule
    condition: str


# ---------------------------------------------------------------------------
# Sigma Engine
# ---------------------------------------------------------------------------

class SigmaEngine:
    """
    Loads and evaluates Sigma rules against TelemetryEvent objects.

    Parameters
    ----------
    rules_dir : str | Path
        Directory containing *.yml Sigma rule files.
    """

    def __init__(self, rules_dir: str | Path = "rules") -> None:
        self._rules: List[_CompiledRule] = []
        self._load_rules(Path(rules_dir))

    def _load_rules(self, rules_dir: Path) -> None:
        if not rules_dir.exists():
            log.warning("Sigma rules directory not found: %s", rules_dir)
            return

        for path in sorted(rules_dir.glob("*.yml")):
            try:
                rule = self._parse_rule_file(path)
                if rule:
                    self._rules.append(rule)
                    log.debug("Loaded Sigma rule: %s (%s)", rule.title, path.name)
            except Exception as exc:
                log.error("Failed to load rule %s: %s", path.name, exc)

        log.info("SigmaEngine loaded %d rules from %s", len(self._rules), rules_dir)

    def _parse_rule_file(self, path: Path) -> Optional[_CompiledRule]:
        with open(path, "r", encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)

        if not doc or not isinstance(doc, dict):
            return None

        detection = doc.get("detection", {})
        if not detection:
            return None

        condition = str(detection.get("condition", "selection"))

        # Collect all named selection groups (everything except 'condition')
        selections: Dict[str, Dict[str, Any]] = {}
        for key, val in detection.items():
            if key == "condition":
                continue
            if isinstance(val, dict):
                selections[key] = val

        tags_raw = doc.get("tags", [])
        mitre_tags = [t for t in tags_raw if isinstance(t, str) and t.startswith("attack.")]

        return _CompiledRule(
            rule_id=str(doc.get("id", path.stem)),
            title=str(doc.get("title", path.stem)),
            severity=str(doc.get("level", "medium")).lower(),
            mitre_tags=mitre_tags,
            description=str(doc.get("description", "")),
            selections=selections,
            condition=condition.strip(),
        )

    # ------------------------------------------------------------------
    # Condition evaluator
    # ------------------------------------------------------------------

    def _eval_condition(
        self,
        rule: _CompiledRule,
        event: TelemetryEvent,
    ) -> Tuple[bool, List[str]]:
        """
        Evaluate the rule's condition string against the event.
        Returns (matched: bool, matched_selection_names: list).
        """
        # Pre-compute which named selections match
        sel_results: Dict[str, bool] = {
            name: _evaluate_selection(event, sel_dict)
            for name, sel_dict in rule.selections.items()
        }

        matched_names = [n for n, v in sel_results.items() if v]

        cond = rule.condition.strip().lower()

        # --- "1 of them" ---
        if re.match(r"1\s+of\s+(them|selection\*)", cond):
            matched = any(sel_results.values())
            return matched, matched_names if matched else []

        # --- "all of them" ---
        if re.match(r"all\s+of\s+(them|selection\*)", cond):
            matched = all(sel_results.values())
            return matched, list(sel_results.keys()) if matched else []

        # --- Tokenise: handles "sel1", "not sel1", "sel1 and sel2", "sel1 or sel2"
        def _eval_expr(expr: str) -> bool:
            expr = expr.strip()
            # Handle NOT
            if expr.startswith("not "):
                inner = expr[4:].strip()
                return not sel_results.get(inner, False)
            # Handle AND
            if " and " in expr:
                parts = [p.strip() for p in expr.split(" and ")]
                return all(_eval_expr(p) for p in parts)
            # Handle OR
            if " or " in expr:
                parts = [p.strip() for p in expr.split(" or ")]
                return any(_eval_expr(p) for p in parts)
            # Plain group name
            return sel_results.get(expr, False)

        matched = _eval_expr(cond)
        return matched, matched_names if matched else []

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def evaluate(self, event: TelemetryEvent) -> List[SigmaMatch]:
        """
        Evaluate all loaded rules against a single TelemetryEvent.

        Returns
        -------
        List[SigmaMatch]
            All rules that fired, in load order.
        """
        hits: List[SigmaMatch] = []
        for rule in self._rules:
            matched, sel_names = self._eval_condition(rule, event)
            if matched:
                hits.append(
                    SigmaMatch(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        mitre_tags=rule.mitre_tags,
                        description=rule.description,
                        matched_selections=sel_names,
                    )
                )
        return hits

    def rule_count(self) -> int:
        return len(self._rules)

    def list_rules(self) -> List[Dict[str, Any]]:
        return [
            {
                "id": r.rule_id,
                "title": r.title,
                "severity": r.severity,
                "mitre": r.mitre_tags,
            }
            for r in self._rules
        ]
