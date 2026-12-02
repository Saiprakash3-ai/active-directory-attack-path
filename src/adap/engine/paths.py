"""Attack-path enumeration and ranking.

Supports shortest paths, bounded all-simple-path enumeration (for the
multi-path analysis milestone) and k-shortest-path variants.
"""

from __future__ import annotations

import itertools
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import networkx as nx

from ..graph.graph import ADGraph
from ..graph.model import EdgeKind, NodeKind

__all__ = [
    "DEFAULT_TARGET_KINDS",
    "AttackPath",
    "PathEngine",
]

DEFAULT_TARGET_KINDS = (NodeKind.DOMAIN,)


@dataclass(slots=True)
class AttackPath:
    """One concrete path from an entry identity to a critical target."""

    nodes: list[str]
    edges: list[tuple[str, str, str]]
    score: float = 0.0
    kinds: list[str] = field(default_factory=list)

    @property
    def length(self) -> int:
        return len(self.edges)

    @property
    def entry(self) -> str:
        return self.nodes[0] if self.nodes else ""

    @property
    def target(self) -> str:
        return self.nodes[-1] if self.nodes else ""

    def to_dict(self, graph: ADGraph | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "nodes": list(self.nodes),
            "edges": [
                {"source": s, "target": t, "kind": k} for s, t, k in self.edges
            ],
            "score": round(self.score, 6),
            "length": self.length,
            "kinds": list(self.kinds),
        }
        if graph is not None:
            payload["node_labels"] = {
                node_id: graph.node(node_id).label
                for node_id in self.nodes
                if graph.get_node(node_id) is not None
            }
        return payload


class PathEngine:
    """Enumerates attack paths over the traversable subgraph."""

    def __init__(self, graph: ADGraph, edge_kinds: Sequence[EdgeKind] | None = None) -> None:
        self.graph = graph
        self.edge_kinds = list(edge_kinds) if edge_kinds else None
        self._simple = graph.attack_subgraph(self.edge_kinds)

    # -- inputs -----------------------------------------------------------

    def entry_points(self, kinds: Sequence[NodeKind] | None = None) -> list[str]:
        wanted = set(kinds) if kinds else {NodeKind.USER, NodeKind.COMPUTER}
        return [n.id for n in self.graph.nodes if n.kind in wanted and self._simple.has_node(n.id)]

    def critical_targets(self, kinds: Sequence[NodeKind] | None = None) -> list[str]:
        wanted = set(kinds) if kinds else set(DEFAULT_TARGET_KINDS)
        targets = [n.id for n in self.graph.nodes if n.kind in wanted and self._simple.has_node(n.id)]
        high = [
            n.id
            for n in self.graph.nodes
            if n.highvalue and self._simple.has_node(n.id)
        ]
        seen: dict[str, None] = {}
        for node_id in itertools.chain(high, targets):
            seen.setdefault(node_id, None)
        return list(seen)

    # -- enumeration ------------------------------------------------------

    def shortest_paths(
        self,
        sources: Sequence[str] | None = None,
        targets: Sequence[str] | None = None,
        limit_per_pair: int = 3,
    ) -> list[AttackPath]:
        src = list(sources) if sources is not None else self.entry_points()
        dst = list(targets) if targets is not None else self.critical_targets()
        found: list[AttackPath] = []
        for source, target in itertools.product(src, dst):
            if source == target:
                continue
            try:
                paths = nx.all_shortest_paths(self._simple, source, target)
                for raw in itertools.islice(paths, limit_per_pair):
                    found.append(self._build_path(raw))
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue
        found.sort(key=lambda p: (-p.score, p.length))
        return found

    def all_simple_paths(
        self,
        sources: Sequence[str] | None = None,
        targets: Sequence[str] | None = None,
        max_depth: int = 8,
        max_paths: int = 5000,
    ) -> list[AttackPath]:
        """Bounded enumeration of simple paths for multi-path analysis."""
        src = list(sources) if sources is not None else self.entry_points()
        dst = set(targets) if targets is not None else set(self.critical_targets())
        found: list[AttackPath] = []
        for source in src:
            for raw in nx.all_simple_paths(
                self._simple, source, dst, cutoff=max_depth
            ):
                found.append(self._build_path(raw))
                if len(found) >= max_paths:
                    return sorted(found, key=lambda p: (-p.score, p.length))
        return sorted(found, key=lambda p: (-p.score, p.length))

    def k_shortest_paths(
        self,
        source: str,
        target: str,
        k: int = 5,
        weight: str | None = None,
    ) -> list[AttackPath]:
        edge_weight: Any = self._weight if weight is None else weight
        try:
            raw_paths = nx.shortest_simple_paths(self._simple, source, target, weight=edge_weight)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return []
        out: list[AttackPath] = []
        for raw in itertools.islice(raw_paths, k):
            out.append(self._build_path(raw))
        return out

    def reachable(self, source: str) -> set[str]:
        if source not in self._simple:
            return set()
        return nx.descendants(self._simple, source) | {source}

    def edge_lookup(self) -> dict[tuple[str, str], list[str]]:
        lookup: dict[tuple[str, str], list[str]] = {}
        for edge in self.graph.edges:
            if edge.kind in self._edge_kind_set():
                lookup.setdefault((edge.source, edge.target), []).append(edge.kind.value)
        return lookup

    # -- internals --------------------------------------------------------

    def _edge_kind_set(self) -> set[EdgeKind]:
        if self.edge_kinds is None:
            return {e.kind for e in self.graph.edges if e.traversable}
        return set(self.edge_kinds)

    def _weight(self, source: str, target: str, data: dict[str, Any]) -> float:
        risk = float(data.get("risk_weight", 0.3))
        return max(0.01, 1.0 - risk)

    def _build_path(self, raw: Sequence[str]) -> AttackPath:
        edges: list[tuple[str, str, str]] = []
        kinds: list[str] = []
        score = 0.0
        for source, target in itertools.pairwise(raw):
            data = self._simple[source][target]
            chosen = data.get("kinds", ["Unknown"])
            kind = chosen[0]
            for candidate in chosen:
                if candidate in self._edge_kind_set():
                    kind = candidate
                    break
            edges.append((source, target, kind))
            kinds.append(kind)
            score += self._edge_risk(kind)
        score += 0.05 * len(raw)
        return AttackPath(nodes=list(raw), edges=edges, score=round(score, 6), kinds=kinds)

    def _edge_risk(self, kind_value: str) -> float:
        for kind in EdgeKind:
            if kind.value == kind_value:
                return self._risk_for(kind)
        return 0.1

    def _risk_for(self, kind: EdgeKind) -> float:
        from ..graph.model import EDGE_PROFILES

        return EDGE_PROFILES.get(kind, EDGE_PROFILES[EdgeKind.UNKNOWN]).risk_weight
