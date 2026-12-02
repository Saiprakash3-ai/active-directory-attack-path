"""HTTP API for the Active Directory Attack Path toolkit.

The API is a thin, read-only wrapper around the analysis engine. It accepts a
graph document, runs the requested analysis and returns JSON. Nothing in this
module mutates a directory or executes a remediation: the API analyses graphs
that the caller has already collected.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from .engine.chokepoints import ChokepointAnalyzer
from .engine.paths import PathEngine
from .engine.remediation import GreedyPlanner, ILPPlanner, RemediationPlanner
from .engine.structural import PropagationSimulator, StructuralAnalyzer
from .exploit.sddl import analyze_sddl, parse_sddl
from .graph.graph import ADGraph
from .graph.model import EdgeKind
from .ingest.sharphound import SharpHoundIngestor
from .telemetry.sessions import SessionCorrelator

__all__ = ["GraphRequest", "app", "create_app"]

app = FastAPI(
    title="Active Directory Attack Path",
    description=(
        "Attack-path graph intelligence, risk-aware remediation and Kerberos "
        "credential-exposure analysis for on-premises Active Directory."
    ),
    version="0.1.0",
)


class GraphRequest(BaseModel):
    """A graph document or a pointer to a graph file."""

    graph: dict[str, Any] | None = Field(default=None, description="Graph JSON document.")
    path: str | None = Field(default=None, description="Path to a graph JSON file.")
    kinds: list[str] | None = Field(default=None, description="Edge kinds to keep.")
    top_n: int = Field(default=25, ge=1, le=500)
    sources: list[str] | None = Field(default=None)
    targets: list[str] | None = Field(default=None)

    def load(self) -> ADGraph:
        if self.graph is not None:
            return ADGraph.from_dict(self.graph)
        if self.path is not None:
            candidate = Path(self.path)
            if not candidate.exists():
                raise HTTPException(status_code=404, detail=f"graph file not found: {self.path}")
            return ADGraph.read_json(candidate)
        raise HTTPException(status_code=400, detail="either graph or path is required")


def _edge_kinds(kinds: list[str] | None) -> list[EdgeKind] | None:
    if not kinds:
        return None
    selected: list[EdgeKind] = []
    for raw in kinds:
        for piece in str(raw).split(","):
            piece = piece.strip()
            if not piece:
                continue
            try:
                selected.append(EdgeKind(piece))
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=f"unknown edge kind: {piece}") from exc
    return selected or None


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness probe."""
    return {"status": "ok"}


@app.get("/version")
def version() -> dict[str, str]:
    """Report the toolkit version."""
    from . import __version__

    return {"version": __version__}


@app.post("/graph/stats")
def graph_stats(request: GraphRequest = Body(...)) -> dict[str, Any]:
    """Return node and edge counts for a graph."""
    graph = request.load()
    stats = graph.stats()
    return {
        "stats": stats.to_dict(),
        "issues": graph.validate(),
        "domain": graph.domain,
        "name": graph.name,
    }


@app.post("/graph/paths")
def graph_paths(request: GraphRequest = Body(...)) -> dict[str, Any]:
    """Enumerate shortest attack paths from entry identities to critical targets."""
    graph = request.load()
    engine = PathEngine(graph, _edge_kinds(request.kinds))
    paths = engine.shortest_paths(request.sources, request.targets, limit_per_pair=3)
    return {
        "count": len(paths),
        "entry_points": engine.entry_points(),
        "critical_targets": engine.critical_targets(),
        "paths": [path.to_dict(graph) for path in paths],
    }


@app.post("/graph/chokepoints")
def graph_chokepoints(request: GraphRequest = Body(...)) -> dict[str, Any]:
    """Compute the four benchmark chokepoint metrics."""
    graph = request.load()
    analyzer = ChokepointAnalyzer(graph, _edge_kinds(request.kinds))
    results = analyzer.analyze(
        sources=request.sources,
        targets=request.targets,
        top_n=request.top_n,
    )
    return {
        "count": len(results),
        "metrics": [
            "shortest_path",
            "betweenness",
            "connection_based",
            "reachability_delta",
        ],
        "chokepoints": [item.to_dict() for item in results],
    }


@app.post("/graph/structure")
def graph_structure(request: GraphRequest = Body(...)) -> dict[str, Any]:
    """Cluster the graph and report the consensus of three anomaly models."""
    graph = request.load()
    analyzer = StructuralAnalyzer(graph, _edge_kinds(request.kinds))
    comparison = analyzer.run()
    return comparison.to_dict()


@app.post("/graph/propagate")
def graph_propagate(
    request: GraphRequest = Body(...),
    iterations: int = Query(default=25, ge=1, le=1000),
    probability: float = Query(default=0.35, ge=0.0, le=1.0),
    repeats: int = Query(default=30, ge=1, le=500),
    seed: int = Query(default=1337),
) -> dict[str, Any]:
    """Simulate compromise propagation and estimate the time to compromise."""
    graph = request.load()
    simulator = PropagationSimulator(graph, _edge_kinds(request.kinds))
    result = simulator.simulate(
        entries=request.sources,
        targets=request.targets,
        iterations=iterations,
        infection_probability=probability,
        repeats=repeats,
        seed=seed,
    )
    return result.to_dict()


@app.post("/graph/remediate")
def graph_remediate(
    request: GraphRequest = Body(...),
    budget: float | None = Query(default=None, ge=0),
    target_reduction: float = Query(default=0.5, ge=0.0, le=1.0),
    strategy: str = Query(default="ilp"),
    max_service_impact: float = Query(default=1.0, ge=0.0),
) -> dict[str, Any]:
    """Plan hardening actions that break the most attack paths."""
    graph = request.load()
    planner = RemediationPlanner(graph, _edge_kinds(request.kinds))
    candidates = planner.candidate_interventions(top_n=request.top_n)
    if strategy.lower() == "greedy":
        plan = GreedyPlanner(planner, budget=budget).solve(candidates, target_reduction)
    else:
        plan = ILPPlanner(
            planner,
            budget=budget,
            max_service_impact=max_service_impact,
        ).solve(candidates, target_reduction)
    return plan.to_dict()


@app.post("/ingest/sharphound")
def ingest_sharphound(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Ingest a SharpHound or legacy BloodHound JSON export."""
    ingestor = SharpHoundIngestor()
    try:
        graph = ingestor.ingest_payloads([("payload", payload)])
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "graph": graph.to_dict(),
        "stats": graph.stats().to_dict(),
        "issues": graph.validate(),
    }


@app.post("/telemetry/sessions")
def telemetry_sessions(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Correlate authentication events into sessions and flag anomalies."""
    records = payload.get("records")
    if not isinstance(records, list):
        raise HTTPException(status_code=400, detail="records must be a list of event mappings")
    correlator = SessionCorrelator(records)
    correlator.build()
    return correlator.report()


@app.post("/sddl/analyse")
def sddl_analyse(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Analyse a security descriptor for dangerous access control entries."""
    descriptor = payload.get("descriptor")
    if not isinstance(descriptor, str) or not descriptor:
        raise HTTPException(status_code=400, detail="descriptor is required")
    try:
        parsed = parse_sddl(descriptor)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"could not parse SDDL: {exc}") from exc
    findings = analyze_sddl(descriptor)
    return {
        "owner": parsed.owner,
        "group": parsed.group,
        "dacl_entries": len(parsed.dacl),
        "findings": [finding.to_dict() for finding in findings],
    }


@app.get("/edge-kinds")
def edge_kinds() -> dict[str, Any]:
    """List the relationship kinds the engine understands."""
    from .graph.model import EDGE_PROFILES

    return {
        "kinds": [
            {
                "value": kind.value,
                "category": profile.category,
                "traversable": profile.traversable,
                "risk_weight": profile.risk_weight,
                "requires_auth": profile.requires_auth,
                "label": profile.label,
            }
            for kind, profile in sorted(
                EDGE_PROFILES.items(),
                key=lambda item: item[0].value,
            )
        ]
    }


def create_app() -> FastAPI:
    """Return the FastAPI application."""
    return app
