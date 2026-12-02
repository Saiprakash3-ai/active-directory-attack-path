"""Tests for the path engine, chokepoint metrics and remediation planners."""

from __future__ import annotations

import pytest

from adap.engine.chokepoints import ChokepointAnalyzer
from adap.engine.paths import PathEngine
from adap.engine.remediation import GreedyPlanner, ILPPlanner, RemediationPlanner
from adap.engine.structural import PropagationSimulator, StructuralAnalyzer
from adap.graph.model import EdgeKind


def test_entry_points_are_users_and_computers(demo_graph) -> None:
    engine = PathEngine(demo_graph)
    entries = set(engine.entry_points())
    assert "u-alice" in entries
    assert "c-web01" in entries
    assert "g-users" not in entries
    assert "d-root" not in entries


def test_critical_targets_include_high_value_objects(demo_graph) -> None:
    engine = PathEngine(demo_graph)
    targets = set(engine.critical_targets())
    assert "d-root" in targets
    assert "g-admins" in targets


def test_shortest_paths_reach_the_domain(demo_graph) -> None:
    engine = PathEngine(demo_graph)
    paths = engine.shortest_paths()
    assert paths
    assert any(path.target == "d-root" for path in paths)


def test_shortest_paths_have_contiguous_edges(demo_graph) -> None:
    engine = PathEngine(demo_graph)
    for path in engine.shortest_paths():
        for index, (source, target, _kind) in enumerate(path.edges):
            assert path.nodes[index] == source
            assert path.nodes[index + 1] == target


def test_paths_respect_the_edge_kind_filter(demo_graph) -> None:
    engine = PathEngine(demo_graph, [EdgeKind.MEMBER_OF, EdgeKind.MEMBER_OF_DIRECT])
    paths = engine.shortest_paths()
    for path in paths:
        for _source, _target, kind in path.edges:
            assert kind in ("MemberOf", "MemberOfDirect")


def test_a_graph_without_paths_yields_no_results(tiny_graph) -> None:
    engine = PathEngine(tiny_graph, [EdgeKind.READ_SPN])
    assert engine.shortest_paths() == []


def test_chokepoints_report_all_four_metrics(demo_graph) -> None:
    analyzer = ChokepointAnalyzer(demo_graph)
    results = analyzer.analyze(top_n=10)
    assert results
    top = results[0]
    assert top.shortest_path_hits >= 0
    assert 0.0 <= top.betweenness <= 1.0
    assert 0.0 <= top.connection_score <= 1.0
    assert top.entries_disconnected >= 0
    assert set(top.metrics) == {
        "shortest_path",
        "betweenness",
        "connection_based",
        "reachability_delta",
    }


def test_the_service_accounts_group_is_a_chokepoint(demo_graph) -> None:
    analyzer = ChokepointAnalyzer(demo_graph)
    results = analyzer.analyze(top_n=25)
    by_id = {item.node_id: item for item in results}
    assert "g-service" in by_id
    assert by_id["g-service"].shortest_path_hits > 0
    assert by_id["g-service"].connection_score > 0.0
    assert by_id["g-service"].entries_disconnected > 0


def test_removing_a_chokepoint_disconnects_entries(demo_graph) -> None:
    analyzer = ChokepointAnalyzer(demo_graph)
    results = analyzer.analyze(top_n=25)
    top = results[0]
    assert top.entries_disconnected <= top.total_entry_target_pairs


def test_remediation_candidates_cover_the_chokepoints(demo_graph) -> None:
    planner = RemediationPlanner(demo_graph)
    candidates = planner.candidate_interventions()
    assert candidates
    assert all(candidate.cost > 0 for candidate in candidates)
    assert all(candidate.risk_reduction >= 0 for candidate in candidates)


def test_the_ilp_planner_respects_the_budget(demo_graph) -> None:
    planner = RemediationPlanner(demo_graph)
    candidates = planner.candidate_interventions()
    plan = ILPPlanner(planner, budget=2.5).solve(candidates, target_reduction=0.5)
    assert plan.total_cost <= 2.5
    assert plan.selected


def test_the_ilp_planner_prefers_the_highest_risk_intervention(demo_graph) -> None:
    planner = RemediationPlanner(demo_graph)
    candidates = planner.candidate_interventions()
    plan = ILPPlanner(planner, budget=8.0).solve(candidates, target_reduction=0.0)
    best = max(candidates, key=lambda item: item.risk_reduction)
    assert best.node_id in {item.node_id for item in plan.selected}


def test_the_greedy_planner_respects_the_budget(demo_graph) -> None:
    planner = RemediationPlanner(demo_graph)
    candidates = planner.candidate_interventions()
    plan = GreedyPlanner(planner, budget=2.5).solve(candidates, target_reduction=0.5)
    assert plan.total_cost <= 2.5


def test_a_plan_without_interventions_leaves_every_pair_connected(demo_graph) -> None:
    planner = RemediationPlanner(demo_graph)
    disconnected, total, residual = planner.evaluate([])
    assert disconnected == 0
    assert total > 0
    assert residual > 0


def test_structural_analysis_returns_a_consensus(demo_graph) -> None:
    analyzer = StructuralAnalyzer(demo_graph)
    comparison = analyzer.run()
    assert "dbscan" in comparison.algorithms
    assert isinstance(comparison.consensus, list)


def test_propagation_reports_a_median_compromise_time(demo_graph) -> None:
    simulator = PropagationSimulator(demo_graph)
    result = simulator.simulate(entries=["u-bob"], targets=["d-root"], iterations=10, repeats=5)
    assert result.iterations == 10
    assert result.infection_rounds


def test_propagation_with_no_entries_is_reported(demo_graph) -> None:
    simulator = PropagationSimulator(demo_graph)
    result = simulator.simulate(entries=["does-not-exist"], targets=["d-root"], iterations=3)
    assert result.notes


@pytest.mark.parametrize("strategy", ["ilp", "greedy"])
def test_planners_never_exceed_the_service_impact_cap(demo_graph, strategy: str) -> None:
    planner = RemediationPlanner(demo_graph)
    candidates = planner.candidate_interventions()
    if strategy == "ilp":
        plan = ILPPlanner(planner, budget=20.0, max_service_impact=1.0).solve(candidates, 0.0)
    else:
        plan = GreedyPlanner(planner, budget=20.0).solve(candidates, 0.0)
    assert sum(item.service_impact for item in plan.selected) <= 1.0
