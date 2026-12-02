"""Tests for the graph model, ingestion and serialization."""

from __future__ import annotations

import json

from adap.graph.graph import ADGraph
from adap.graph.model import Edge, EdgeKind, Node, NodeKind
from adap.ingest.sharphound import SharpHoundIngestor


def test_graph_round_trips_through_json(demo_graph_payload: dict) -> None:
    graph = ADGraph.from_dict(demo_graph_payload)
    payload = graph.to_dict()
    restored = ADGraph.from_dict(payload)
    assert restored.stats().nodes == graph.stats().nodes
    assert restored.stats().edges == graph.stats().edges
    assert restored.domain == graph.domain


def test_graph_stats(demo_graph: ADGraph) -> None:
    stats = demo_graph.stats()
    assert stats.nodes == 16
    assert stats.edges == 25
    assert stats.by_node_kind["user"] == 7
    assert stats.by_node_kind["group"] == 4
    assert stats.by_node_kind["domain"] == 1


def test_graph_validation_reports_no_issues(demo_graph: ADGraph) -> None:
    assert demo_graph.validate() == []


def test_graph_validation_flags_dangling_edges(demo_graph_payload: dict) -> None:
    payload = json.loads(json.dumps(demo_graph_payload))
    payload["edges"].append({"source": "u-alice", "target": "missing", "kind": "MemberOf"})
    graph = ADGraph.from_dict(payload)
    issues = graph.validate()
    assert any("dangling" in issue for issue in issues)


def test_attack_subgraph_only_keeps_traversable_edges(tiny_graph: ADGraph) -> None:
    tiny_graph.add_edge(Edge(source="u-a", target="d-c", kind=EdgeKind.READ_SPN))
    subgraph = tiny_graph.attack_subgraph()
    assert subgraph.has_edge("u-a", "g-b")
    assert subgraph.has_edge("g-b", "d-c")


def test_attack_subgraph_honours_the_kind_filter(tiny_graph: ADGraph) -> None:
    subgraph = tiny_graph.attack_subgraph([EdgeKind.MEMBER_OF])
    assert subgraph.has_edge("u-a", "g-b")
    assert not subgraph.has_edge("g-b", "d-c")


def test_node_label_falls_back_to_the_identifier() -> None:
    assert Node(id="u-1", kind=NodeKind.USER).label == "u-1"
    assert Node(id="u-1", kind=NodeKind.USER, name="alice").label == "alice"


def test_write_and_read_json(tmp_path, demo_graph: ADGraph) -> None:
    target = tmp_path / "graph.json"
    demo_graph.write_json(target)
    restored = ADGraph.read_json(target)
    assert restored.stats().nodes == demo_graph.stats().nodes
    assert json.loads(target.read_text(encoding="utf-8"))["schema_version"] == "1.0"


def test_sharphound_ingest_builds_a_graph() -> None:
    payload = {
        "meta": {
            "collected": "2026-01-01T00:00:00Z",
            "collector": "test",
        },
        "data": [
            {
                "ObjectID": "S-1-5-21-1-2-3-1001",
                "Name": "alice",
                "Properties": {"objecttype": "user", "domain": "lab.local"},
                "Relationships": [
                    {
                        "Type": "MemberOf",
                        "Target": "S-1-5-21-1-2-3-1002",
                    }
                ],
            },
            {
                "ObjectID": "S-1-5-21-1-2-3-1002",
                "Name": "admins",
                "Properties": {
                    "objecttype": "group",
                    "domain": "lab.local",
                    "highvalue": True,
                },
                "Relationships": [],
            },
        ],
    }
    graph = SharpHoundIngestor().ingest_payloads([("payload", payload)])
    assert graph.stats().nodes == 2
    assert graph.stats().edges == 1
    assert graph.source == "sharphound"
    assert graph.domain == "lab.local"


def test_legacy_bloodhound_ingest_builds_a_graph() -> None:
    payload = {
        "meta": {"domains": [{"name": "lab.local"}]},
        "nodes": {
            "S-1-5-21-1-2-3-1001": {
                "ObjectID": "S-1-5-21-1-2-3-1001",
                "Name": "alice",
                "Properties": {"objecttype": "user", "domain": "lab.local"},
            },
            "S-1-5-21-1-2-3-1002": {
                "ObjectID": "S-1-5-21-1-2-3-1002",
                "Name": "admins",
                "Properties": {"objecttype": "group", "domain": "lab.local"},
            },
        },
        "edges": [
            {
                "Source": "S-1-5-21-1-2-3-1001",
                "Target": "S-1-5-21-1-2-3-1002",
                "Type": "MemberOf",
            }
        ],
    }
    graph = SharpHoundIngestor().ingest_payloads([("legacy", payload)])
    assert graph.stats().nodes == 2
    assert graph.stats().edges == 1
