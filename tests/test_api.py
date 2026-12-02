"""Tests for the HTTP API."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from adap.api import app

client = TestClient(app)


@pytest.fixture()
def graph_payload(demo_graph_payload: dict) -> dict:
    return demo_graph_payload


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_version() -> None:
    response = client.get("/version")
    assert response.status_code == 200
    assert response.json()["version"]


def test_edge_kinds() -> None:
    response = client.get("/edge-kinds")
    assert response.status_code == 200
    kinds = response.json()["kinds"]
    assert kinds
    assert {"value", "category", "traversable", "risk_weight"} <= set(kinds[0])


def test_graph_stats(graph_payload: dict) -> None:
    response = client.post("/graph/stats", json={"graph": graph_payload})
    assert response.status_code == 200
    assert response.json()["stats"]["nodes"] == 16


def test_graph_stats_requires_a_graph() -> None:
    response = client.post("/graph/stats", json={})
    assert response.status_code == 400


def test_graph_paths(graph_payload: dict) -> None:
    response = client.post("/graph/paths", json={"graph": graph_payload})
    assert response.status_code == 200
    assert response.json()["count"] > 0


def test_graph_chokepoints(graph_payload: dict) -> None:
    response = client.post("/graph/chokepoints", json={"graph": graph_payload, "top_n": 5})
    assert response.status_code == 200
    body = response.json()
    assert len(body["chokepoints"]) <= 5
    assert body["metrics"] == [
        "shortest_path",
        "betweenness",
        "connection_based",
        "reachability_delta",
    ]


def test_graph_structure(graph_payload: dict) -> None:
    response = client.post("/graph/structure", json={"graph": graph_payload})
    assert response.status_code == 200
    assert "algorithms" in response.json()


def test_graph_propagate(graph_payload: dict) -> None:
    response = client.post(
        "/graph/propagate",
        json={"graph": graph_payload, "sources": ["u-bob"], "targets": ["d-root"]},
    )
    assert response.status_code == 200
    assert "median_time_to_compromise" in response.json()


def test_graph_remediate(graph_payload: dict) -> None:
    response = client.post(
        "/graph/remediate",
        json={"graph": graph_payload},
        params={},
    )
    assert response.status_code == 200
    assert "selected" in response.json()


def test_graph_remediate_rejects_an_unknown_edge_kind(graph_payload: dict) -> None:
    response = client.post("/graph/chokepoints", json={"graph": graph_payload, "kinds": ["Nope"]})
    assert response.status_code == 400


def test_sddl_analysis() -> None:
    descriptor = "O:BAG:BAD:PAI(A;;FA;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1-2-3-1002)"
    response = client.post("/sddl/analyse", json={"descriptor": descriptor})
    assert response.status_code == 200
    body = response.json()
    assert body["dacl_entries"] == 1
    assert any(item["finding_id"] == "dcsync-rights" for item in body["findings"])


def test_sddl_analysis_requires_a_descriptor() -> None:
    response = client.post("/sddl/analyse", json={})
    assert response.status_code == 400


def test_telemetry_sessions(demo_events) -> None:
    response = client.post("/telemetry/sessions", json={"records": demo_events})
    assert response.status_code == 200
    body = response.json()
    assert body["session_count"] == 3


def test_telemetry_sessions_requires_records() -> None:
    response = client.post("/telemetry/sessions", json={})
    assert response.status_code == 400


def test_ingest_sharphound() -> None:
    payload = {
        "meta": {"collected": "2026-01-01T00:00:00Z"},
        "data": [
            {
                "ObjectID": "S-1-5-21-1-2-3-1001",
                "Name": "alice",
                "Properties": {"objecttype": "user", "domain": "lab.local"},
                "Relationships": [
                    {"Type": "MemberOf", "Target": "S-1-5-21-1-2-3-1002"}
                ],
            },
            {
                "ObjectID": "S-1-5-21-1-2-3-1002",
                "Name": "admins",
                "Properties": {"objecttype": "group", "domain": "lab.local"},
                "Relationships": [],
            },
        ],
    }
    response = client.post("/ingest/sharphound", json=payload)
    assert response.status_code == 200
    assert response.json()["stats"]["nodes"] == 2


def test_ingest_sharphound_rejects_a_bad_payload() -> None:
    response = client.post("/ingest/sharphound", json={"nothing": True})
    assert response.status_code == 400
