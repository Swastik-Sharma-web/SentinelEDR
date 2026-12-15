"""
detection/correlator.py
========================
Multi-Stage Attack-Chain Graph Correlator for SentinelEDR Phase 2.

Uses a NetworkX DiGraph where nodes are process_guids and directed edges
represent parent→child spawn relationships. The correlator:

  1. Ingests TelemetryEvent objects in real time.
  2. Wires every event into the lineage graph via parent_process_guid → process_guid.
  3. Accumulates per-node metadata: Sigma rule hits, feature vectors, event types.
  4. Propagates suspicion scores up and down the process tree.
  5. Declares a **Correlated Multi-Stage Attack Chain** when two or more distinct
     MITRE ATT&CK technique IDs appear anywhere in the same connected subtree.
  6. Evicts stale nodes outside a 15-minute sliding window.

Usage
-----
    from detection.correlator import AttackChainCorrelator
    correlator = AttackChainCorrelator()

    for event in event_stream():
        sigma_matches = sigma_engine.evaluate(event)
        feature_vec, named = extractor.extract(event)
        chains = correlator.ingest(event, sigma_matches, named)
        for chain in chains:
            print(chain)

    # Export graph for a known root node
    graph_json = correlator.export_chain_graph(root_guid)
"""

from __future__ import annotations

import json
import logging
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

import networkx as nx

from telemetry.schema import TelemetryEvent
from detection.sigma_engine import SigmaMatch

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CHAIN_WINDOW_MINUTES: int = 15      # evict nodes older than this
MIN_TECHNIQUES_FOR_CHAIN: int = 2   # min distinct MITRE IDs to declare a chain

# Score contribution weights for chain risk calculation
_SEVERITY_WEIGHTS = {
    "informational": 5,
    "low":           15,
    "medium":        30,
    "high":          60,
    "critical":      90,
}

# ---------------------------------------------------------------------------
# Chain alert dataclass
# ---------------------------------------------------------------------------

class ChainAlert:
    """
    Represents a detected multi-stage attack chain.

    Attributes
    ----------
    chain_id      : Unique identifier for this chain detection.
    root_guid     : process_guid of the root (oldest ancestor) node.
    node_guids    : All process_guids in the correlated tree.
    mitre_tactics : Distinct MITRE technique IDs collected across the tree.
    chain_risk_score : Normalised 0–100 risk score for the whole chain.
    event_count   : Total number of events in the chain.
    stages        : List of human-readable stage descriptions.
    """

    def __init__(
        self,
        chain_id: str,
        root_guid: str,
        node_guids: List[str],
        mitre_tactics: List[str],
        chain_risk_score: float,
        event_count: int,
        stages: List[str],
    ) -> None:
        self.chain_id = chain_id
        self.root_guid = root_guid
        self.node_guids = node_guids
        self.mitre_tactics = mitre_tactics
        self.chain_risk_score = chain_risk_score
        self.event_count = event_count
        self.stages = stages

    def __str__(self) -> str:
        tactics_str = ", ".join(self.mitre_tactics) if self.mitre_tactics else "—"
        return (
            f"\n{'━'*70}\n"
            f"  🔗 MULTI-STAGE ATTACK CHAIN DETECTED\n"
            f"  Chain ID     : {self.chain_id}\n"
            f"  Root GUID    : {self.root_guid}\n"
            f"  Nodes        : {len(self.node_guids)}\n"
            f"  Events       : {self.event_count}\n"
            f"  MITRE ATT&CK : {tactics_str}\n"
            f"  Risk Score   : {self.chain_risk_score:.1f}/100\n"
            f"  Stages       :\n"
            + "".join(f"    [{i+1}] {s}\n" for i, s in enumerate(self.stages))
            + f"{'━'*70}"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "root_guid": self.root_guid,
            "node_guids": self.node_guids,
            "mitre_tactics": self.mitre_tactics,
            "chain_risk_score": self.chain_risk_score,
            "event_count": self.event_count,
            "stages": self.stages,
        }


# ---------------------------------------------------------------------------
# AttackChainCorrelator
# ---------------------------------------------------------------------------

class AttackChainCorrelator:
    """
    Correlates TelemetryEvents into a process lineage graph and detects
    multi-stage attack chains spanning multiple MITRE ATT&CK techniques.

    Parameters
    ----------
    window_minutes : int
        How long to retain nodes in the graph (default 15 minutes).
    min_techniques : int
        Minimum distinct MITRE technique IDs needed to fire a chain alert
        (default 2).
    """

    def __init__(
        self,
        window_minutes: int = CHAIN_WINDOW_MINUTES,
        min_techniques: int = MIN_TECHNIQUES_FOR_CHAIN,
    ) -> None:
        self.window_minutes = window_minutes
        self.min_techniques = min_techniques
        self._graph: nx.DiGraph = nx.DiGraph()
        # Tracks chain_ids already alerted so we don't re-fire duplicates
        self._alerted_chains: Set[str] = set()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _now_ts() -> float:
        return datetime.now(timezone.utc).timestamp()

    @staticmethod
    def _parse_ts(ts_str: str) -> float:
        try:
            dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            return dt.timestamp()
        except (ValueError, AttributeError):
            return AttackChainCorrelator._now_ts()

    def _evict_stale_nodes(self) -> None:
        """Remove nodes older than window_minutes from the graph."""
        cutoff = self._now_ts() - (self.window_minutes * 60)
        stale = [
            n for n, data in self._graph.nodes(data=True)
            if data.get("first_seen", 0) < cutoff
        ]
        for node in stale:
            self._graph.remove_node(node)

    def _ensure_node(self, guid: str, event: TelemetryEvent) -> None:
        """Add or update a node in the graph."""
        ts = self._parse_ts(event.timestamp)
        if guid not in self._graph:
            self._graph.add_node(
                guid,
                image=event.image,
                pid=event.process_id,
                first_seen=ts,
                last_seen=ts,
                events=[],
                sigma_hits=[],           # List[SigmaMatch]
                mitre_techniques=set(),  # Distinct MITRE IDs
                suspicion_score=0.0,
                feature_vectors=[],
            )
        else:
            self._graph.nodes[guid]["last_seen"] = ts
            # Update image if it was blank before
            if not self._graph.nodes[guid].get("image"):
                self._graph.nodes[guid]["image"] = event.image

    def _add_sigma_hits(
        self, guid: str, matches: List[SigmaMatch]
    ) -> None:
        """Attach Sigma match metadata to a node."""
        node = self._graph.nodes[guid]
        node["sigma_hits"].extend(matches)
        for m in matches:
            for tag in m.mitre_tags:
                if "t1" in tag.lower():
                    node["mitre_techniques"].add(tag)
            # Update suspicion score
            increment = _SEVERITY_WEIGHTS.get(m.severity, 20)
            node["suspicion_score"] = min(
                100.0, node["suspicion_score"] + increment
            )

    def _propagate_scores(self, guid: str) -> None:
        """
        Propagate 20% of a node's suspicion score to its ancestors
        and 15% to its direct children (infection spreading heuristic).
        """
        if guid not in self._graph:
            return
        score = self._graph.nodes[guid]["suspicion_score"]

        # Propagate UP to ancestors
        for ancestor in nx.ancestors(self._graph, guid):
            if ancestor in self._graph:
                self._graph.nodes[ancestor]["suspicion_score"] = min(
                    100.0,
                    self._graph.nodes[ancestor]["suspicion_score"] + score * 0.20,
                )

        # Propagate DOWN to direct children
        for child in self._graph.successors(guid):
            if child in self._graph:
                self._graph.nodes[child]["suspicion_score"] = min(
                    100.0,
                    self._graph.nodes[child]["suspicion_score"] + score * 0.15,
                )

    def _collect_subtree_techniques(
        self, root_guid: str
    ) -> Tuple[Set[str], List[str]]:
        """
        Return (all_mitre_ids, all_node_guids) for the subtree rooted at root_guid.
        """
        # Include both descendants and ancestors to get the full tree
        descendants = set(nx.descendants(self._graph, root_guid))
        ancestors = set(nx.ancestors(self._graph, root_guid))
        all_nodes = descendants | ancestors | {root_guid}
        all_nodes = {n for n in all_nodes if n in self._graph}

        all_techniques: Set[str] = set()
        for n in all_nodes:
            all_techniques |= self._graph.nodes[n].get("mitre_techniques", set())

        return all_techniques, list(all_nodes)

    def _find_root(self, guid: str) -> str:
        """Walk up predecessors to find the root ancestor."""
        current = guid
        visited = set()
        while True:
            preds = list(self._graph.predecessors(current))
            if not preds or current in visited:
                return current
            visited.add(current)
            current = preds[0]

    def _build_chain_stages(self, node_guids: List[str]) -> List[str]:
        """Generate human-readable stage descriptions from the chain nodes."""
        stages = []
        for guid in node_guids:
            if guid not in self._graph:
                continue
            data = self._graph.nodes[guid]
            img = (data.get("image") or "?").split("\\")[-1]
            hits = data.get("sigma_hits", [])
            techniques = sorted(data.get("mitre_techniques", set()))
            if hits:
                rule_names = ", ".join(h.title for h in hits[:2])
                tech_str = " | ".join(techniques[:3])
                stages.append(f"{img}: {rule_names} [{tech_str}]")
            else:
                stages.append(f"{img}: (no Sigma match)")
        return stages

    def _compute_chain_risk(self, node_guids: List[str]) -> float:
        """
        Compute an aggregate chain risk score (0–100) from node scores.
        Uses the max node score + 10% bonus for each additional technique.
        """
        scores = [
            self._graph.nodes[n].get("suspicion_score", 0.0)
            for n in node_guids
            if n in self._graph
        ]
        if not scores:
            return 0.0
        base = max(scores)
        # Count distinct techniques across all nodes
        all_tech: Set[str] = set()
        for n in node_guids:
            if n in self._graph:
                all_tech |= self._graph.nodes[n].get("mitre_techniques", set())
        bonus = min(30.0, len(all_tech) * 7.5)
        return min(100.0, base + bonus)

    def _check_for_chain(self, guid: str) -> Optional[ChainAlert]:
        """
        After updating a node, check whether its subtree constitutes a
        multi-stage attack chain. Returns a ChainAlert if detected, else None.
        """
        if guid not in self._graph:
            return None

        root_guid = self._find_root(guid)
        techniques, all_nodes = self._collect_subtree_techniques(root_guid)

        # Filter: need minimum technique diversity
        tech_ids = {t for t in techniques if "t1" in t.lower()}
        if len(tech_ids) < self.min_techniques:
            return None

        # Dedup: build a canonical chain key to avoid repeat alerts
        chain_key = f"{root_guid}::{':'.join(sorted(tech_ids))}"
        if chain_key in self._alerted_chains:
            return None
        self._alerted_chains.add(chain_key)

        # Count total events in chain
        total_events = sum(
            len(self._graph.nodes[n].get("events", []))
            for n in all_nodes
            if n in self._graph
        )

        stages = self._build_chain_stages(all_nodes)
        risk = self._compute_chain_risk(all_nodes)

        return ChainAlert(
            chain_id=_guid(),
            root_guid=root_guid,
            node_guids=all_nodes,
            mitre_tactics=sorted(tech_ids),
            chain_risk_score=risk,
            event_count=max(total_events, len(all_nodes)),
            stages=[s for s in stages if "no Sigma" not in s] or stages,
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def ingest(
        self,
        event: TelemetryEvent,
        sigma_matches: Optional[List[SigmaMatch]] = None,
        feature_named: Optional[Dict[str, float]] = None,
    ) -> List[ChainAlert]:
        """
        Ingest one event into the correlation graph.

        Returns
        -------
        List[ChainAlert]
            Any newly detected multi-stage attack chains triggered by this event.
            Typically empty for most events; non-empty when a chain threshold is crossed.
        """
        self._evict_stale_nodes()

        guid = event.process_guid or str(event.process_id)
        parent_guid = (
            getattr(event, "parent_process_guid", None)
            or (str(event.parent_process_id) if event.parent_process_id else None)
        )

        # Ensure node exists
        self._ensure_node(guid, event)
        node_data = self._graph.nodes[guid]
        node_data["events"].append(event.event_id)
        if feature_named:
            node_data["feature_vectors"].append(feature_named)

        # Wire parent → child edge
        if parent_guid and parent_guid != guid:
            if parent_guid not in self._graph:
                # Create a placeholder parent node
                self._graph.add_node(
                    parent_guid,
                    image=event.parent_image or "",
                    pid=event.parent_process_id or 0,
                    first_seen=self._parse_ts(event.timestamp),
                    last_seen=self._parse_ts(event.timestamp),
                    events=[],
                    sigma_hits=[],
                    mitre_techniques=set(),
                    suspicion_score=0.0,
                    feature_vectors=[],
                )
            if not self._graph.has_edge(parent_guid, guid):
                self._graph.add_edge(parent_guid, guid)

        # Attach Sigma matches
        if sigma_matches:
            self._add_sigma_hits(guid, sigma_matches)
            self._propagate_scores(guid)

        # Check for chain
        chain = self._check_for_chain(guid)
        return [chain] if chain else []

    def export_chain_graph(self, root_guid: str) -> str:
        """
        Export the process tree rooted at root_guid as a JSON object.

        Returns
        -------
        str — JSON string with structure:
            {
              "root_guid": "...",
              "nodes": [{"id":..., "image":..., "suspicion_score":..., "mitre":[...]}],
              "edges": [{"source":..., "target":...}],
              "mitre_tactics": [...],
              "chain_risk_score": 87.5
            }
        """
        techniques, all_node_guids = self._collect_subtree_techniques(root_guid)

        nodes = []
        for guid in all_node_guids:
            if guid not in self._graph:
                continue
            d = self._graph.nodes[guid]
            nodes.append({
                "id": guid,
                "image": d.get("image", ""),
                "pid": d.get("pid", 0),
                "suspicion_score": round(d.get("suspicion_score", 0.0), 2),
                "mitre_techniques": sorted(d.get("mitre_techniques", set())),
                "sigma_rule_titles": [h.title for h in d.get("sigma_hits", [])],
                "event_ids": d.get("events", []),
            })

        edges = [
            {"source": u, "target": v}
            for u, v in self._graph.edges()
            if u in all_node_guids and v in all_node_guids
        ]

        chain_risk = self._compute_chain_risk(all_node_guids)

        payload = {
            "root_guid": root_guid,
            "nodes": nodes,
            "edges": edges,
            "mitre_tactics": sorted(techniques),
            "chain_risk_score": round(chain_risk, 2),
        }
        return json.dumps(payload, indent=2)

    def node_count(self) -> int:
        return self._graph.number_of_nodes()

    def edge_count(self) -> int:
        return self._graph.number_of_edges()

    def top_suspicious_nodes(self, n: int = 5) -> List[Tuple[str, float]]:
        """Return the top-n (guid, suspicion_score) tuples."""
        scored = [
            (guid, data.get("suspicion_score", 0.0))
            for guid, data in self._graph.nodes(data=True)
        ]
        return sorted(scored, key=lambda x: x[1], reverse=True)[:n]


def _guid() -> str:
    return "{" + str(uuid.uuid4()).upper() + "}"
