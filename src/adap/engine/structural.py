"""Unsupervised structural analysis of AD graphs.

Implements feature extraction, DBSCAN (default), optional HDBSCAN and
Isolation Forest comparison, plus a susceptible-infected propagation simulator
and a continuous-time Markov chain estimate of the median time to compromise
domain administration.

Grounding: "Unsupervised Learning for Lateral-Movement-Based Threat
Mitigation" (2024) for centrality + density clustering + SI simulation, and
"Rethinking Attack Path Management" (IEEE CSF 2025) for the connection-based
chokepoint framing.
"""

from __future__ import annotations

import random
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import networkx as nx
import numpy as np

from ..graph.graph import ADGraph
from ..graph.model import EdgeKind, NodeKind

__all__ = [
    "ClusterComparison",
    "FeatureMatrix",
    "PropagationResult",
    "PropagationSimulator",
    "StructuralAnalyzer",
    "extract_features",
]


@dataclass(slots=True)
class FeatureMatrix:
    node_ids: list[str]
    feature_names: list[str]
    matrix: np.ndarray

    def row(self, node_id: str) -> dict[str, float]:
        idx = self.node_ids.index(node_id)
        return {name: float(self.matrix[idx, i]) for i, name in enumerate(self.feature_names)}

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_ids": list(self.node_ids),
            "feature_names": list(self.feature_names),
            "matrix": self.matrix.tolist(),
        }


def extract_features(graph: ADGraph, edge_kinds: Sequence[EdgeKind] | None = None) -> FeatureMatrix:
    """Build the structural feature matrix used by the unsupervised models."""
    allowed = set(edge_kinds) if edge_kinds else None
    simple = graph.attack_subgraph(edge_kinds)
    node_ids = sorted(node.id for node in graph.nodes)
    if not node_ids:
        return FeatureMatrix([], [], np.zeros((0, 0)))

    in_deg = dict(simple.in_degree())
    out_deg = dict(simple.out_degree())
    try:
        pagerank = nx.pagerank(simple) if simple.number_of_nodes() else {}
    except Exception:
        pagerank = {}
    try:
        closeness = nx.closeness_centrality(simple) if simple.number_of_nodes() else {}
    except Exception:
        closeness = {}
    try:
        betweenness = nx.betweenness_centrality(simple) if simple.number_of_nodes() else {}
    except Exception:
        betweenness = {}
    try:
        eigenvector = nx.eigenvector_centrality(simple, max_iter=500) if simple.number_of_nodes() else {}
    except Exception:
        eigenvector = {}

    node_by_id = {n.id: n for n in graph.nodes}
    name_hits: dict[str, int] = {}
    for edge in graph.edges:
        if allowed is not None and edge.kind not in allowed:
            continue
        name_hits[edge.kind.value] = name_hits.get(edge.kind.value, 0) + 1

    feature_names = [
        "in_degree",
        "out_degree",
        "total_degree",
        "pagerank",
        "closeness",
        "betweenness",
        "eigenvector",
        "acl_edge_count",
        "credential_edge_count",
        "replication_edge_count",
        "delegation_edge_count",
        "session_edge_count",
        "high_value",
        "enabled",
        "is_group",
        "is_computer",
        "is_user",
    ]

    matrix = np.zeros((len(node_ids), len(feature_names)), dtype=float)
    for i, node_id in enumerate(node_ids):
        node = node_by_id[node_id]
        acl = 0.0
        credential = 0.0
        replication = 0.0
        delegation = 0.0
        session = 0.0
        for edge in graph.edges:
            if edge.source != node_id and edge.target != node_id:
                continue
            category = edge.profile.category
            if category == "acl":
                acl += 1
            elif category == "credential":
                credential += 1
            elif category == "replication":
                replication += 1
            elif category == "delegation":
                delegation += 1
            elif category == "session":
                session += 1
        matrix[i] = [
            in_deg.get(node_id, 0),
            out_deg.get(node_id, 0),
            in_deg.get(node_id, 0) + out_deg.get(node_id, 0),
            pagerank.get(node_id, 0.0),
            closeness.get(node_id, 0.0),
            betweenness.get(node_id, 0.0),
            eigenvector.get(node_id, 0.0),
            acl,
            credential,
            replication,
            delegation,
            session,
            1.0 if node.highvalue else 0.0,
            1.0 if node.enabled else 0.0,
            1.0 if node.kind == NodeKind.GROUP else 0.0,
            1.0 if node.kind == NodeKind.COMPUTER else 0.0,
            1.0 if node.kind == NodeKind.USER else 0.0,
        ]
    return FeatureMatrix(node_ids=node_ids, feature_names=feature_names, matrix=matrix)


@dataclass(slots=True)
class ClusterComparison:
    algorithms: dict[str, dict[str, Any]] = field(default_factory=dict)
    consensus: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        algorithms: dict[str, Any] = {}
        for name, payload in self.algorithms.items():
            algorithms[name] = {
                key: value.tolist() if isinstance(value, np.ndarray) else value
                for key, value in payload.items()
            }
        return {"algorithms": algorithms, "consensus": list(self.consensus)}


class StructuralAnalyzer:
    """Runs DBSCAN and optional HDBSCAN / Isolation Forest over the graph."""

    def __init__(self, graph: ADGraph, edge_kinds: Sequence[EdgeKind] | None = None) -> None:
        self.graph = graph
        self.edge_kinds = edge_kinds
        self.features = extract_features(graph, edge_kinds)

    def run(
        self,
        eps: float = 0.5,
        min_samples: int = 3,
        min_cluster_size: int = 3,
        isolation_contamination: float = 0.1,
    ) -> ClusterComparison:
        comparison = ClusterComparison()
        matrix = self.features.matrix
        if matrix.size == 0:
            return comparison

        dbscan_labels, dbscan_info = self._dbscan(matrix, eps, min_samples)
        comparison.algorithms["dbscan"] = {
            "labels": dbscan_labels,
            "noise_nodes": int(np.sum(dbscan_labels == -1)),
            "clusters": int(len(set(dbscan_labels.tolist())) - (1 if -1 in dbscan_labels else 0)),
            "parameters": {"eps": eps, "min_samples": min_samples},
            **dbscan_info,
        }

        hdbscan_result = self._hdbscan(matrix, min_cluster_size)
        if hdbscan_result is not None:
            labels, info = hdbscan_result
            comparison.algorithms["hdbscan"] = {
                "labels": labels,
                "noise_nodes": int(np.sum(labels == -1)),
                "clusters": int(len(set(labels.tolist())) - (1 if -1 in labels else 0)),
                "parameters": {"min_cluster_size": min_cluster_size},
                **info,
            }

        iso_result = self._isolation_forest(matrix, isolation_contamination)
        if iso_result is not None:
            labels, info = iso_result
            comparison.algorithms["isolation_forest"] = {
                "labels": labels,
                "outlier_nodes": int(np.sum(labels == -1)),
                "parameters": {"contamination": isolation_contamination},
                **info,
            }

        comparison.consensus = self._consensus(comparison)
        return comparison

    # -- algorithms -------------------------------------------------------

    def _dbscan(self, matrix: np.ndarray, eps: float, min_samples: int) -> tuple[np.ndarray, dict[str, Any]]:
        from sklearn.cluster import DBSCAN
        from sklearn.preprocessing import StandardScaler

        scaled = StandardScaler().fit_transform(matrix)
        model = DBSCAN(eps=eps, min_samples=min_samples)
        labels = model.fit_predict(scaled)
        return labels.astype(int), {"scaled": True}

    def _hdbscan(self, matrix: np.ndarray, min_cluster_size: int) -> tuple[np.ndarray, dict[str, Any]] | None:
        try:
            from sklearn.cluster import HDBSCAN
            from sklearn.preprocessing import StandardScaler
        except Exception:
            return None
        scaled = StandardScaler().fit_transform(matrix)
        model = HDBSCAN(min_cluster_size=min_cluster_size)
        labels = model.fit_predict(scaled)
        return labels.astype(int), {"scaled": True}

    def _isolation_forest(
        self, matrix: np.ndarray, contamination: float
    ) -> tuple[np.ndarray, dict[str, Any]] | None:
        try:
            from sklearn.ensemble import IsolationForest
        except Exception:
            return None
        model = IsolationForest(contamination=contamination, random_state=1337)
        model.fit(matrix)
        predictions = model.predict(matrix)
        labels = np.where(predictions == -1, -1, 0).astype(int)
        return labels, {"score_samples": model.score_samples(matrix).round(6).tolist()}

    def _consensus(self, comparison: ClusterComparison) -> list[str]:
        """Nodes flagged as high-risk by at least two of the three models."""
        votes: dict[str, int] = {}
        for algo in ("dbscan", "hdbscan", "isolation_forest"):
            payload = comparison.algorithms.get(algo)
            if not payload:
                continue
            labels = payload.get("labels")
            if labels is None:
                continue
            for node_id, label in zip(self.features.node_ids, np.asarray(labels).tolist(), strict=False):
                if label == -1:
                    votes[node_id] = votes.get(node_id, 0) + 1
        threshold = 2 if len(comparison.algorithms) >= 2 else 1
        return sorted(node_id for node_id, count in votes.items() if count >= threshold)


@dataclass(slots=True)
class PropagationResult:
    iterations: int
    infection_rounds: list[dict[str, Any]] = field(default_factory=list)
    median_time_to_compromise: float | None = None
    final_infected_fraction: float = 0.0
    compromised_targets: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "iterations": self.iterations,
            "infection_rounds": self.infection_rounds,
            "median_time_to_compromise": self.median_time_to_compromise,
            "final_infected_fraction": round(self.final_infected_fraction, 6),
            "compromised_targets": list(self.compromised_targets),
            "notes": list(self.notes),
        }


class PropagationSimulator:
    """Susceptible-infected propagation plus a CTMC hitting-time estimate."""

    def __init__(self, graph: ADGraph, edge_kinds: Sequence[EdgeKind] | None = None) -> None:
        self.graph = graph
        self.simple = graph.attack_subgraph(edge_kinds)

    def simulate(
        self,
        entries: Sequence[str] | None = None,
        targets: Sequence[str] | None = None,
        iterations: int = 25,
        infection_probability: float = 0.35,
        seed: int = 1337,
        repeats: int = 30,
    ) -> PropagationResult:
        rng = random.Random(seed)
        entry_ids = list(entries) if entries else self._default_entries()
        target_ids = list(targets) if targets else self._default_targets()
        result = PropagationResult(iterations=iterations)
        known = set(self.simple.nodes)
        unknown_entries = [node_id for node_id in entry_ids if node_id not in known]
        unknown_targets = [node_id for node_id in target_ids if node_id not in known]
        entry_ids = [node_id for node_id in entry_ids if node_id in known]
        target_ids = [node_id for node_id in target_ids if node_id in known]
        if unknown_entries:
            result.notes.append(f"ignored unknown entries: {', '.join(unknown_entries)}")
        if unknown_targets:
            result.notes.append(f"ignored unknown targets: {', '.join(unknown_targets)}")
        if not entry_ids or not target_ids:
            result.notes.append("no entry points or targets available")
            return result

        compromise_times: list[int] = []
        for _ in range(max(1, repeats)):
            infected = set(entry_ids)
            round_log: list[dict[str, Any]] = []
            compromised_at: int | None = None
            for step in range(1, iterations + 1):
                newly: set[str] = set()
                for node_id in list(infected):
                    for successor in self.simple.successors(node_id):
                        if successor in infected:
                            continue
                        if rng.random() < infection_probability:
                            newly.add(successor)
                infected |= newly
                round_log.append(
                    {
                        "step": step,
                        "newly_infected": len(newly),
                        "total_infected": len(infected),
                    }
                )
                if compromised_at is None and set(target_ids) & infected:
                    compromised_at = step
                    break
            if compromised_at is not None:
                compromise_times.append(compromised_at)
            if len(result.infection_rounds) == 0:
                result.infection_rounds = round_log
            result.final_infected_fraction = len(infected) / max(1, self.simple.number_of_nodes())
            result.compromised_targets = sorted(set(target_ids) & infected)

        if compromise_times:
            compromise_times.sort()
            mid = len(compromise_times) // 2
            if len(compromise_times) % 2:
                median = float(compromise_times[mid])
            else:
                median = (compromise_times[mid - 1] + compromise_times[mid]) / 2.0
            result.median_time_to_compromise = median
        else:
            result.notes.append("targets not reached within the configured horizon")
        return result

    def ctmc_hitting_time(
        self,
        entry: str,
        target: str,
        rate_scale: float = 1.0,
    ) -> float | None:
        """Expected hitting time from ``entry`` to ``target`` in a CTMC.

        Edge transition rates derive from the relationship risk weights, so
        higher-risk relationships are traversed faster in the model.
        """
        if entry not in self.simple or target not in self.simple:
            return None
        if not nx.has_path(self.simple, entry, target):
            return None
        nodes = list(nx.descendants(self.simple, entry) | {entry})
        index = {node_id: i for i, node_id in enumerate(nodes)}
        size = len(nodes)
        q = np.zeros((size, size), dtype=float)
        for source in nodes:
            outgoing = list(self.simple.successors(source))
            rates = []
            for successor in outgoing:
                weight = float(self.simple[source][successor].get("risk_weight", 0.3))
                rates.append(max(1e-3, rate_scale * (1.0 - min(weight, 0.99))))
            total = sum(rates)
            if total <= 0:
                continue
            for successor, rate in zip(outgoing, rates, strict=False):
                q[index[source], index[successor]] = rate / total
                q[index[source], index[source]] -= rate / total
        target_idx = index[target]
        [i for i, n in enumerate(nodes) if n == target]
        transient = [i for i in range(size) if i != target_idx]
        if not transient:
            return 0.0
        q_t = q[np.ix_(transient, transient)]
        n_mat = np.linalg.solve(np.eye(len(transient)) - q_t, np.ones(len(transient)))
        for pos, node_id in enumerate(nodes):
            if node_id == target:
                continue
            if node_id in index and index[node_id] == transient[pos]:
                pass
        expected = 0.0
        for pos, node_id in enumerate(nodes):
            if node_id == target:
                continue
            t_pos = transient.index(pos)
            expected = max(expected, n_mat[t_pos, 0] / max(1e-9, 1.0 - q_t[t_pos, t_pos]))
        return float(expected)

    def _default_entries(self) -> list[str]:
        return [
            n.id
            for n in self.graph.nodes
            if n.kind in (NodeKind.USER, NodeKind.COMPUTER) and self.simple.has_node(n.id)
        ]

    def _default_targets(self) -> list[str]:
        return [n.id for n in self.graph.nodes if n.kind == NodeKind.DOMAIN and self.simple.has_node(n.id)]
