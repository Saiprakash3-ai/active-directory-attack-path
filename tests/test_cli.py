"""Smoke tests for the command line interface."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from adap.cli import app

runner = CliRunner()


@pytest.fixture()
def graph_path(tmp_path, demo_graph_payload: dict) -> str:
    target = tmp_path / "graph.json"
    target.write_text(json.dumps(demo_graph_payload), encoding="utf-8")
    return str(target)


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "adap" in result.stdout


def test_graph_stats(graph_path: str) -> None:
    result = runner.invoke(app, ["graph", "stats", "--graph-path", graph_path])
    assert result.exit_code == 0
    assert "nodes" in result.stdout


def test_graph_paths(graph_path: str) -> None:
    result = runner.invoke(app, ["graph", "paths", "--graph-path", graph_path, "--limit", "3"])
    assert result.exit_code == 0


def test_graph_chokepoints(graph_path: str) -> None:
    result = runner.invoke(app, ["graph", "chokepoints", "--graph-path", graph_path, "--top-n", "5"])
    assert result.exit_code == 0
    assert "Chokepoints" in result.stdout


def test_graph_ml(graph_path: str) -> None:
    result = runner.invoke(app, ["graph", "ml", "--graph-path", graph_path])
    assert result.exit_code == 0
    assert "algorithms" in result.stdout


def test_graph_propagate(graph_path: str) -> None:
    result = runner.invoke(
        app,
        ["graph", "propagate", "--graph-path", graph_path, "--entry", "u-bob", "--target", "d-root"],
    )
    assert result.exit_code == 0
    assert "median_time_to_compromise" in result.stdout


def test_graph_remediate(graph_path: str) -> None:
    result = runner.invoke(app, ["graph", "remediate", "--graph-path", graph_path, "--budget", "5"])
    assert result.exit_code == 0
    assert "Remediation plan" in result.stdout


def test_graph_chain(graph_path: str) -> None:
    result = runner.invoke(
        app,
        ["graph", "chain", "--graph-path", graph_path, "--source", "u-bob", "--target", "d-root"],
    )
    assert result.exit_code == 0
    assert "chain" in result.stdout


def test_sessions(tmp_path, demo_events) -> None:
    target = tmp_path / "events.jsonl"
    target.write_text("\n".join(json.dumps(item) for item in demo_events), encoding="utf-8")
    result = runner.invoke(app, ["sessions", "--events", str(target)])
    assert result.exit_code == 0
    assert "Logon sessions" in result.stdout


def test_sddl() -> None:
    descriptor = "O:BAG:BAD:PAI(A;;FA;1131f6aa-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1-2-3-1002)"
    result = runner.invoke(app, ["sddl", descriptor])
    assert result.exit_code == 0
    assert "dcsync-rights" in result.stdout


def test_sddl_rejects_a_bad_descriptor() -> None:
    result = runner.invoke(app, ["sddl", "nonsense"])
    assert result.exit_code == 1


def test_graph_stats_reports_a_missing_file(tmp_path) -> None:
    result = runner.invoke(app, ["graph", "stats", "--graph-path", str(tmp_path / "nope.json")])
    assert result.exit_code == 2
    assert "graph not found" in result.output
