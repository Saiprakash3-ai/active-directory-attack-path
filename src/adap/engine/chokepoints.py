"""Chokepoint analysis.

Implements the four benchmark metrics required by the research design:

1. Shortest-path chokepoints - nodes that appear on enumerated shortest paths.
2. Betweenness centrality - structural share of shortest paths through a node.
3. Connection-based reachability chokepoints - share of reachable
   entry/target pairs whose connectivity depends on a node.
4. Entry identities disconnected from critical targets - the reachability
   delta produced by removing a candidate node (the intervention metric used
   to rank hardening proposals).

Metric 3 and metric 4 follow the connection-based framing from
"Rethinking Attack Path Management" (IEEE CSF 2025): a node is valuable when
many otherwise reachable connections depend on it, not merely when it lies on
a shortest path.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

import networkx as nx

from ..graph.graph import ADGraph
from ..graph.model import EdgeKind
from .paths import PathEngine

__all__ = ["Chokepoint", "ChokepointAnalyzer", "ChokepointMetric"]


class ChokepointMetric(str):
    pass


SHORTEST_PATH = "shortest_path"
BETWEENNESS = "betweenness"
CONNECTION_BASED = "connection_based"
REACHABILITY_DELTA = "reachability_delta"


@dataclass(slots=True)
class Chokepoint:
    node_id: str
    label: str
    shortest_path_hits: int = 0
    betweenness: float = 0.0
    connection_score: float = 0.0
    connections_dependent: int = 0
    entries_disconnected: int = 0
    total_entry_target_pairs: int = 0
    score: float = 0.0
    metrics: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "label": self.label,
            "shortest_path_hits": self.shortest_path_hits,
            "betweenness": round(self.betweenness, 8),
            "connection_score": round(self.connection_score, 8),
            "connections_dependent": self.connections_dependent,
            "entries_disconnected": self.entries_disconnected,
            "total_entry_target_pairs": self.total_entry_target_pairs,
            "score": round(self.score, 8),
            "metrics": {k: round(v, 8) for k, v in self.metrics.items()},
        }


class ChokepointAnalyzer:
    """Computes the four chokepoint metrics over an AD graph."""

    def __init__(
        self,
        graph: ADGraph,
        edge_kinds: Sequence[EdgeKind] | None = None,
    ) -> None:
        self.graph = graph
        self.engine = PathEngine(graph, edge_kinds)
        self.simple = self.engine._simple

    def analyze(
        self,
        sources: Sequence[str] | None = None,
        targets: Sequence[str] | None = None,
        top_n: int = 25,
    ) -> list[Chokepoint]:
        src = list(sources) if sources is not None else self.engine.entry_points()
        dst = list(targets) if targets is not None else self.engine.critical_targets()
        candidates = self._candidate_nodes(src, dst)
        if not candidates:
            return []

        shortest_hits = self._shortest_path_hits(src, dst)
        betweenness = self._betweenness(candidates)
        dependent = self._connection_dependency(src, dst, candidates)
        reach = self._reachability_delta(src, dst, candidates)

        results: list[Chokepoint] = []
        for node_id in candidates:
            node = self.graph.get_node(node_id)
            label = node.label if node else node_id
            hits = shortest_hits.get(node_id, 0)
            betw = betweenness.get(node_id, 0.0)
            dep = dependent.get(node_id, 0)
            disconnected, total = reach.get(node_id, (0, 0))
            connection_score = dep / total if total else 0.0
            score = self._composite(hits, betw, connection_score, disconnected, total)
            results.append(
                Chokepoint(
                    node_id=node_id,
                    label=label,
                    shortest_path_hits=hits,
                    betweenness=betw,
                    connection_score=connection_score,
                    connections_dependent=dep,
                    entries_disconnected=disconnected,
                    total_entry_target_pairs=total,
                    score=score,
                    metrics={
                        SHORTEST_PATH: hits,
                        BETWEENNESS: betw,
                        CONNECTION_BASED: connection_score,
                        REACHABILITY_DELTA: disconnected / total if total else 0.0,
                    },
                )
            )
        results.sort(key=lambda c: (-c.score, c.label))
        return results[:top_n]

    # -- metric implementations ------------------------------------------

    def _candidate_nodes(self, sources: Sequence[str], targets: Sequence[str]) -> list[str]:
        candidates: set[str] = set()
        src_set = {s for s in sources if s in self.simple}
        dst_set = {t for t in targets if t in self.simple}
        for source in src_set:
            candidates |= nx.descendants(self.simple, source)
        for target in dst_set:
            candidates |= nx.ancestors(self.simple, target)
        candidates &= set(self.simple.nodes)
        candidates -= src_set | dst_set
        return sorted(candidates)

    def _shortest_path_hits(self, sources: Sequence[str], targets: Sequence[str]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for path in self.engine.shortest_paths(sources, targets, limit_per_pair=3):
            for node_id in path.nodes:
                counts[node_id] = counts.get(node_id, 0) + 1
        return counts

    def _betweenness(self, candidates: Iterable[str]) -> dict[str, float]:
        candidate_set = set(candidates)
        try:
            raw = nx.betweenness_centrality(self.simple, normalized=True, weight=None)
        except Exception:
            return {}
        return {node_id: value for node_id, value in raw.items() if node_id in candidate_set}

    def _connection_dependency(
        self, sources: Sequence[str], targets: Sequence[str], candidates: Sequence[str]
    ) -> dict[str, int]:
        """Count entry/target pairs whose connectivity depends on each node.

        A pair (s, t) depends on node n when s and t are connected in the full
        graph but disconnected once n is removed.
        """
        pairs = self._entry_target_pairs(sources, targets)
        dependent: dict[str, int] = dict.fromkeys(candidates, 0)
        candidate_set = set(candidates)
        for source, target in pairs:
            if not nx.has_path(self.simple, source, target):
                continue
            for node_id in self._on_some_path(source, target):
                if node_id in candidate_set:
                    dependent[node_id] += 1
        return dependent

    def _reachability_delta(
        self, sources: Sequence[str], targets: Sequence[str], candidates: Sequence[str]
    ) -> dict[str, tuple[int, int]]:
        pairs = self._entry_target_pairs(sources, targets)
        result: dict[str, tuple[int, int]] = {}
        for node_id in candidates:
            reduced = self.simple.copy()
            reduced.remove_node(node_id)
            disconnected = 0
            for source, target in pairs:
                if source not in reduced or target not in reduced:
                    disconnected += 1
                    continue
                if not nx.has_path(reduced, source, target):
                    disconnected += 1
            result[node_id] = (disconnected, len(pairs))
        return result

    def _entry_target_pairs(self, sources: Sequence[str], targets: Sequence[str]) -> list[tuple[str, str]]:
        src = [s for s in sources if s in self.simple]
        dst = [t for t in targets if t in self.simple]
        pairs: list[tuple[str, str]] = []
        for source in src:
            reachable = nx.descendants(self.simple, source)
            for target in dst:
                if target == source:
                    continue
                if target in reachable:
                    pairs.append((source, target))
        return pairs

    def _on_some_path(self, source: str, target: str) -> set[str]:
        try:
            paths = nx.all_simple_paths(self.simple, source, target, cutoff=10)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return set()
        nodes: set[str] = set()
        for path in paths:
            nodes.update(path)
        return nodes

    @staticmethod
    def _composite(
        hits: int,
        betweenness: float,
        connection_score: float,
        disconnected: int,
        total: int,
    ) -> float:
        if total == 0:
            return 0.0
        hit_term = min(1.0, hits / max(1, total))
        reach_term = disconnected / total
        return round(
            0.25 * hit_term + 0.20 * betweenness + 0.30 * connection_score + 0.25 * reach_term,
            8,
        )
