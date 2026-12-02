"""Graph container built on networkx with typed node/edge accessors."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import networkx as nx
from networkx import DiGraph, MultiDiGraph

from .model import EDGE_PROFILES, Edge, EdgeKind, Node, NodeKind

__all__ = ["SCHEMA_VERSION", "ADGraph", "GraphStats"]

SCHEMA_VERSION = "1.0"


@dataclass(slots=True)
class GraphStats:
    nodes: int = 0
    edges: int = 0
    by_node_kind: dict[str, int] = field(default_factory=dict)
    by_edge_kind: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": self.nodes,
            "edges": self.edges,
            "by_node_kind": self.by_node_kind,
            "by_edge_kind": self.by_edge_kind,
        }


class ADGraph:
    """Directed multigraph of directory objects and relationships."""

    def __init__(self, name: str = "ad-graph", domain: str = "", collected_at: str | None = None) -> None:
        self.name = name
        self.domain = domain
        self.collected_at = collected_at
        self.source: str = "unknown"
        self.meta: dict[str, Any] = {}
        self._nodes: dict[str, Node] = {}
        self._edges: list[Edge] = []
        self._nx = nx.MultiDiGraph()

    def add_node(self, node: Node) -> Node:
        existing = self._nodes.get(node.id)
        if existing is not None:
            for key, value in node.properties.items():
                existing.properties.setdefault(key, value)
            existing.evidence.extend(node.evidence)
            return existing
        self._nodes[node.id] = node
        self._nx.add_node(
            node.id,
            kind=node.kind.value,
            name=node.name,
            domain=node.domain,
            objectid=node.objectid,
            enabled=node.enabled,
            highvalue=node.highvalue,
        )
        return node

    def add_edge(self, edge: Edge, allow_dangling: bool = False) -> Edge:
        """Add an edge to the graph.

        Real collections frequently reference objects that were not collected.
        ``allow_dangling`` keeps such edges in the graph so that
        :meth:`validate` can report them instead of failing the whole load.
        """
        if edge.source not in self._nodes or edge.target not in self._nodes:
            missing = edge.source if edge.source not in self._nodes else edge.target
            if not allow_dangling:
                raise KeyError(f"edge references unknown node id {missing!r}")
        self._edges.append(edge)
        self._nx.add_edge(
            edge.source,
            edge.target,
            key=edge.kind.value,
            kind=edge.kind.value,
            category=edge.profile.category,
            traversable=edge.traversable,
            risk_weight=edge.profile.risk_weight,
        )
        return edge

    def node(self, node_id: str) -> Node:
        return self._nodes[node_id]

    def get_node(self, node_id: str) -> Node | None:
        return self._nodes.get(node_id)

    @property
    def nodes(self) -> list[Node]:
        return list(self._nodes.values())

    @property
    def edges(self) -> list[Edge]:
        return list(self._edges)

    def nodes_of_kind(self, *kinds: NodeKind) -> list[Node]:
        wanted = set(kinds)
        return [n for n in self._nodes.values() if n.kind in wanted]

    def edges_of_kind(self, *kinds: EdgeKind) -> list[Edge]:
        wanted = set(kinds)
        return [e for e in self._edges if e.kind in wanted]

    def successors(self, node_id: str) -> list[str]:
        return list(self._nx.successors(node_id))

    def predecessors(self, node_id: str) -> list[str]:
        return list(self._nx.predecessors(node_id))

    def out_edges(self, node_id: str) -> list[Edge]:
        out: list[Edge] = []
        for _, target, data in self._nx.out_edges(node_id, data=True):
            for edge in self._edges:
                if edge.source == node_id and edge.target == target and edge.kind.value == data["kind"]:
                    out.append(edge)
                    break
        return out

    def nx(self) -> MultiDiGraph:
        return self._nx

    def attack_subgraph(self, kinds: Sequence[EdgeKind] | None = None) -> DiGraph:
        """Collapse the multigraph into a simple digraph of traversable edges."""
        allowed = set(kinds) if kinds else None
        simple = DiGraph()
        for node_id in self._nx.nodes:
            simple.add_node(node_id, **self._nx.nodes[node_id])
        for edge in self._edges:
            if not edge.traversable:
                continue
            if allowed is not None and edge.kind not in allowed:
                continue
            if simple.has_edge(edge.source, edge.target):
                simple[edge.source][edge.target]["risk_weight"] = max(
                    simple[edge.source][edge.target]["risk_weight"], edge.profile.risk_weight
                )
                simple[edge.source][edge.target]["kinds"].append(edge.kind.value)
            else:
                simple.add_edge(
                    edge.source,
                    edge.target,
                    risk_weight=edge.profile.risk_weight,
                    kinds=[edge.kind.value],
                )
        return simple

    def kind_matrix(self) -> dict[str, dict[str, int]]:
        matrix: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for edge in self._edges:
            matrix[edge.kind.value][edge.profile.category] += 1
        return {k: dict(v) for k, v in matrix.items()}

    def stats(self) -> GraphStats:
        by_node: dict[str, int] = defaultdict(int)
        for node in self._nodes.values():
            by_node[node.kind.value] += 1
        by_edge: dict[str, int] = defaultdict(int)
        for edge in self._edges:
            by_edge[edge.kind.value] += 1
        return GraphStats(
            nodes=len(self._nodes),
            edges=len(self._edges),
            by_node_kind=dict(by_node),
            by_edge_kind=dict(by_edge),
        )

    def validate(self) -> list[str]:
        issues: list[str] = []
        if not self._nodes:
            issues.append("graph has no nodes")
        dangling = [
            e
            for e in self._edges
            if e.source not in self._nodes or e.target not in self._nodes
        ]
        if dangling:
            issues.append(f"{len(dangling)} dangling edges")
        unknown_kinds = sorted({e.kind.value for e in self._edges if e.kind not in EDGE_PROFILES})
        if unknown_kinds:
            issues.append(f"unclassified edge kinds: {', '.join(unknown_kinds)}")
        return issues

    def iter_edges(self) -> Iterator[Edge]:
        yield from self._edges

    def merge(self, other: ADGraph) -> ADGraph:
        for node in other.nodes:
            self.add_node(node)
        for edge in other.edges:
            if edge.source in self._nodes and edge.target in self._nodes:
                self.add_edge(edge)
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "graph": {
                "name": self.name,
                "domain": self.domain,
                "collected_at": self.collected_at,
                "source": self.source,
                "meta": self.meta,
            },
            "nodes": [n.to_dict() for n in self._nodes.values()],
            "edges": [e.to_dict() for e in self._edges],
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> ADGraph:
        header = payload.get("graph") or {}
        graph = cls(
            name=str(header.get("name", "ad-graph")),
            domain=str(header.get("domain", "")),
            collected_at=header.get("collected_at"),
        )
        graph.source = str(header.get("source", "unknown"))
        graph.meta = dict(header.get("meta") or {})
        for raw_node in payload.get("nodes") or []:
            graph.add_node(Node.from_dict(raw_node))
        for raw_edge in payload.get("edges") or []:
            graph.add_edge(Edge.from_dict(raw_edge), allow_dangling=True)
        return graph

    def write_json(self, path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(self.to_dict(), indent=2, default=str), encoding="utf-8")
        return out

    @classmethod
    def read_json(cls, path: str | Path) -> ADGraph:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(payload)

    def filter_kinds(self, kinds: Iterable[EdgeKind]) -> ADGraph:
        wanted = set(kinds)
        out = ADGraph(name=self.name, domain=self.domain, collected_at=self.collected_at)
        out.source = self.source
        out.meta = dict(self.meta)
        for node in self._nodes.values():
            out.add_node(node)
        for edge in self._edges:
            if edge.kind in wanted:
                out.add_edge(edge)
        return out
