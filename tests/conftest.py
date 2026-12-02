"""Shared fixtures for the test suite."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from adap.graph.graph import ADGraph
from adap.graph.model import Edge, EdgeKind, Node, NodeKind

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = REPO_ROOT / "data"


@pytest.fixture(scope="session")
def demo_graph_payload() -> dict:
    return json.loads((DATA_DIR / "demo_ad_graph.json").read_text(encoding="utf-8"))


@pytest.fixture()
def demo_graph(demo_graph_payload: dict) -> ADGraph:
    return ADGraph.from_dict(demo_graph_payload)


@pytest.fixture()
def demo_events() -> list[dict]:
    text = (DATA_DIR / "demo_events.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


@pytest.fixture()
def tiny_graph() -> ADGraph:
    """A three node graph with a single attack path."""
    graph = ADGraph(name="tiny", domain="lab.local")
    graph.add_node(Node(id="u-a", kind=NodeKind.USER, name="alice"))
    graph.add_node(Node(id="g-b", kind=NodeKind.GROUP, name="admins", highvalue=True))
    graph.add_node(Node(id="d-c", kind=NodeKind.DOMAIN, name="lab.local", highvalue=True))
    graph.add_edge(Edge(source="u-a", target="g-b", kind=EdgeKind.MEMBER_OF))
    graph.add_edge(Edge(source="g-b", target="d-c", kind=EdgeKind.DCSYNC))
    return graph
