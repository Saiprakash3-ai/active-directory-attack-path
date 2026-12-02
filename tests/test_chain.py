"""Tests for the exploitation chain synthesis and the technique catalogue."""

from __future__ import annotations

from adap.engine.paths import PathEngine
from adap.exploit.chain import build_chain, chain_for_path, steps_for_kind
from adap.exploit.techniques import TECHNIQUES, technique_for_edge, techniques_for_path
from adap.graph.model import EdgeKind


def test_every_edge_kind_has_a_technique() -> None:
    for kind in EdgeKind:
        if kind is EdgeKind.UNKNOWN:
            continue
        catalogue = technique_for_edge(kind)
        assert catalogue, f"{kind} has no attack technique"


def test_every_referenced_technique_exists() -> None:
    from adap.exploit.techniques import _EDGE_TECHNIQUES, _NODE_TECHNIQUES

    referenced: set[str] = set()
    for identifiers in _EDGE_TECHNIQUES.values():
        referenced.update(identifiers)
    for identifiers in _NODE_TECHNIQUES.values():
        referenced.update(identifiers)
    assert referenced <= set(TECHNIQUES)


def test_technique_catalogue_has_unique_identifiers() -> None:
    identifiers = list(TECHNIQUES)
    assert len(identifiers) == len(set(identifiers))


def test_a_path_produces_a_chain(demo_graph) -> None:
    engine = PathEngine(demo_graph)
    paths = engine.shortest_paths()
    chain = build_chain(paths[0], demo_graph)
    assert chain.steps
    assert chain.source == paths[0].entry
    assert chain.target == paths[0].target


def test_chain_steps_have_attack_techniques(demo_graph) -> None:
    engine = PathEngine(demo_graph)
    path = next(item for item in engine.shortest_paths() if item.target == "d-root")
    chain = build_chain(path, demo_graph)
    assert all(step.technique for step in chain.steps)


def test_a_dcsync_edge_produces_a_dcsync_step() -> None:
    chain = chain_for_path(
        "u-a",
        "d-c",
        [("u-a", "d-c", EdgeKind.DCSYNC.value)],
    )
    assert chain.steps[0].technique == "T1003.006"
    assert chain.steps[0].ready


def test_a_write_spn_edge_produces_a_roasting_step() -> None:
    chain = chain_for_path(
        "u-a",
        "u-b",
        [("u-a", "u-b", EdgeKind.WRITE_SPN.value)],
    )
    assert chain.steps[0].technique == "T1558.003"


def test_the_step_library_covers_the_common_edges() -> None:
    for kind in (
        EdgeKind.DCSYNC,
        EdgeKind.WRITE_SPN,
        EdgeKind.HAS_SESSION,
        EdgeKind.GENERIC_ALL,
        EdgeKind.MEMBER_OF,
    ):
        assert steps_for_kind(kind)


def test_techniques_for_a_path_are_deduplicated(demo_graph) -> None:
    engine = PathEngine(demo_graph)
    path = engine.shortest_paths()[0]
    catalogue = techniques_for_path(path.kinds)
    identifiers = [item.id for item in catalogue]
    assert len(identifiers) == len(set(identifiers))


def test_the_chain_summary_reports_readiness() -> None:
    chain = chain_for_path(
        "u-a",
        "d-c",
        [("u-a", "g-b", EdgeKind.MEMBER_OF.value), ("g-b", "d-c", EdgeKind.DCSYNC.value)],
    )
    assert "2 step chain" in chain.summary
    assert "ready" in chain.summary
