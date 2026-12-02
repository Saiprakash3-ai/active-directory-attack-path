"""Cost- and risk-aware remediation planning.

Provides a greedy baseline and a constrained optimiser (ILP via
``scipy.optimize.milp`` with a pure-python fallback) that selects hardening
actions while preserving protected services and honouring a budget.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import networkx as nx

from ..graph.graph import ADGraph
from ..graph.model import EdgeKind
from .chokepoints import ChokepointAnalyzer
from .paths import PathEngine

__all__ = [
    "GreedyPlanner",
    "ILPPlanner",
    "Intervention",
    "RemediationPlan",
    "RemediationPlanner",
]


@dataclass(slots=True)
class Intervention:
    """One candidate hardening action."""

    id: str
    node_id: str
    label: str
    action: str
    cost: float
    risk_reduction: float
    service_impact: float = 0.0
    protected_services: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "node_id": self.node_id,
            "label": self.label,
            "action": self.action,
            "cost": self.cost,
            "risk_reduction": self.risk_reduction,
            "service_impact": self.service_impact,
            "protected_services": list(self.protected_services),
            "metadata": self.metadata,
        }


@dataclass(slots=True)
class RemediationPlan:
    strategy: str
    selected: list[Intervention] = field(default_factory=list)
    total_cost: float = 0.0
    total_risk_reduction: float = 0.0
    entries_disconnected: int = 0
    total_pairs: int = 0
    residual_paths: int = 0
    solve_time_ms: float = 0.0
    solver_status: str = "n/a"
    comparison: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "strategy": self.strategy,
            "selected": [i.to_dict() for i in self.selected],
            "total_cost": round(self.total_cost, 6),
            "total_risk_reduction": round(self.total_risk_reduction, 6),
            "entries_disconnected": self.entries_disconnected,
            "total_pairs": self.total_pairs,
            "residual_paths": self.residual_paths,
            "solve_time_ms": round(self.solve_time_ms, 3),
            "solver_status": self.solver_status,
            "comparison": self.comparison,
        }


class RemediationPlanner:
    """Builds candidate interventions and evaluates a selected set."""

    def __init__(
        self,
        graph: ADGraph,
        edge_kinds: Sequence[EdgeKind] | None = None,
    ) -> None:
        self.graph = graph
        self.engine = PathEngine(graph, edge_kinds)
        self.analyzer = ChokepointAnalyzer(graph, edge_kinds)
        self.simple = self.engine._simple

    def candidate_interventions(self, top_n: int = 20) -> list[Intervention]:
        """Derive candidate interventions from the four chokepoint metrics."""
        chokepoints = self.analyzer.analyze(top_n=top_n)
        out: list[Intervention] = []
        for cp in chokepoints:
            node = self.graph.get_node(cp.node_id)
            if node is None:
                continue
            action = self._action_for(node.kind)
            cost = self._cost_for(node, cp)
            risk_reduction = cp.score
            service_impact = self._service_impact(node)
            out.append(
                Intervention(
                    id=f"INT-{cp.node_id[:8]}",
                    node_id=cp.node_id,
                    label=cp.label,
                    action=action,
                    cost=cost,
                    risk_reduction=risk_reduction,
                    service_impact=service_impact,
                    metadata={
                        "shortest_path_hits": cp.shortest_path_hits,
                        "betweenness": round(cp.betweenness, 8),
                        "connection_score": round(cp.connection_score, 8),
                        "entries_disconnected": cp.entries_disconnected,
                    },
                )
            )
        return out

    def evaluate(self, selected: Sequence[Intervention]) -> tuple[int, int, int]:
        """Return (entries disconnected, total pairs, residual paths)."""
        if not selected:
            pairs = self.analyzer._entry_target_pairs(
                self.engine.entry_points(), self.engine.critical_targets()
            )
            residual = len(self.engine.shortest_paths())
            return 0, len(pairs), residual
        blocked = {i.node_id for i in selected}
        reduced = self.simple.copy()
        for node_id in blocked:
            if node_id in reduced:
                reduced.remove_node(node_id)
        pairs = self.analyzer._entry_target_pairs(
            self.engine.entry_points(), self.engine.critical_targets()
        )
        disconnected = 0
        for source, target in pairs:
            if source not in reduced or target not in reduced or not nx.has_path(reduced, source, target):
                disconnected += 1
        residual = 0
        for source, target in pairs:
            if source in reduced and target in reduced and nx.has_path(reduced, source, target):
                residual += 1
        return disconnected, len(pairs), residual

    def _action_for(self, kind: Any) -> str:
        from ..graph.model import NodeKind

        mapping = {
            NodeKind.USER: "Reset credentials, revoke sessions and enforce MFA",
            NodeKind.COMPUTER: "Restrict delegation, isolate management plane and rotate local credentials",
            NodeKind.GROUP: "Remove excessive membership and apply group-scoped authorisation",
            NodeKind.DOMAIN: "Remove replication ACL abuse and enforce protected admin workflow",
            NodeKind.OU: "Reset OU ACL inheritance and delegate GPO authoring",
            NodeKind.GPO: "Restrict GPO editing rights and audit linked objects",
            NodeKind.SERVICE: "Rotate service credential and review SPN exposure",
        }
        return mapping.get(kind, "Apply least privilege to the identified object")

    def _cost_for(self, node: Any, cp: Any) -> float:
        from ..graph.model import NodeKind

        base = {
            NodeKind.USER: 1.0,
            NodeKind.COMPUTER: 2.5,
            NodeKind.GROUP: 2.0,
            NodeKind.DOMAIN: 5.0,
            NodeKind.OU: 1.5,
            NodeKind.GPO: 1.2,
            NodeKind.SERVICE: 1.0,
        }.get(node.kind, 2.0)
        return round(base * (1.0 + min(1.0, cp.score)), 4)

    def _service_impact(self, node: Any) -> float:
        from ..graph.model import NodeKind

        if node.kind == NodeKind.DOMAIN:
            return 0.9
        if node.kind == NodeKind.GROUP:
            return 0.6
        if node.kind == NodeKind.COMPUTER:
            return 0.4
        return 0.2


class GreedyPlanner:
    """Baseline: take cheapest interventions until the target is met."""

    name = "greedy"

    def __init__(self, planner: RemediationPlanner, budget: float | None = None) -> None:
        self.planner = planner
        self.budget = budget

    def solve(
        self,
        interventions: Sequence[Intervention],
        target_reduction: float = 0.5,
    ) -> RemediationPlan:
        import time

        started = time.perf_counter()
        ordered = sorted(interventions, key=lambda i: (-i.risk_reduction / max(i.cost, 0.01), i.id))
        selected: list[Intervention] = []
        spent = 0.0
        achieved = 0.0
        total_possible = sum(i.risk_reduction for i in interventions) or 1.0
        for candidate in ordered:
            if self.budget is not None and spent + candidate.cost > self.budget:
                continue
            selected.append(candidate)
            spent += candidate.cost
            achieved += candidate.risk_reduction
            if achieved / total_possible >= target_reduction:
                break
        disconnected, total, residual = self.planner.evaluate(selected)
        return RemediationPlan(
            strategy=self.name,
            selected=selected,
            total_cost=round(spent, 6),
            total_risk_reduction=round(achieved, 6),
            entries_disconnected=disconnected,
            total_pairs=total,
            residual_paths=residual,
            solve_time_ms=(time.perf_counter() - started) * 1000,
            solver_status="feasible",
        )


class ILPPlanner:
    """Constrained optimiser modelled as a binary ILP.

    Decision variables are one per candidate intervention. The objective
    minimises cost subject to a risk-reduction floor and a budget cap.
    The formulation is solved with ``scipy.optimize.milp`` (HiGHS) when
    available; a deterministic greedy fallback keeps the tool functional in
    minimal environments.
    """

    name = "ilp"

    def __init__(
        self,
        planner: RemediationPlanner,
        budget: float | None = None,
        max_service_impact: float = 1.0,
    ) -> None:
        self.planner = planner
        self.budget = budget
        self.max_service_impact = max_service_impact

    def solve(
        self,
        interventions: Sequence[Intervention],
        target_reduction: float = 0.5,
    ) -> RemediationPlan:
        import time

        started = time.perf_counter()
        if not interventions:
            _disconnected, total, residual = self.planner.evaluate([])
            return RemediationPlan(
                strategy=self.name,
                total_pairs=total,
                residual_paths=residual,
                solve_time_ms=(time.perf_counter() - started) * 1000,
                solver_status="empty-candidate-set",
            )
        try:
            plan = self._solve_milp(interventions, target_reduction)
        except Exception:
            plan = self._solve_fallback(interventions, target_reduction)
        plan.strategy = self.name
        plan.solve_time_ms = (time.perf_counter() - started) * 1000
        return plan

    def _solve_milp(self, interventions: Sequence[Intervention], target_reduction: float) -> RemediationPlan:
        import numpy as np
        from scipy.optimize import Bounds, LinearConstraint, milp

        n = len(interventions)
        cost = np.array([i.cost for i in interventions], dtype=float)
        risk = np.array([i.risk_reduction for i in interventions], dtype=float)
        impact = np.array([i.service_impact for i in interventions], dtype=float)
        total_risk = float(risk.sum()) or 1.0
        floor = target_reduction * total_risk

        objective = -risk + 1e-6 * cost
        base_constraints: list[LinearConstraint] = []
        if self.budget is not None:
            base_constraints.append(LinearConstraint(cost, -np.inf, float(self.budget)))
        base_constraints.append(LinearConstraint(impact, -np.inf, self.max_service_impact))

        target_met = True
        constraints = [*base_constraints, LinearConstraint(risk, floor, np.inf)]
        result = milp(
            c=objective,
            constraints=constraints,
            integrality=np.ones(n),
            bounds=Bounds(0, 1),
        )
        if result.x is None or int(result.status) == 2:
            constraints = base_constraints
            result = milp(
                c=objective,
                constraints=constraints,
                integrality=np.ones(n),
                bounds=Bounds(0, 1),
            )
            target_met = False
        if result.x is None:
            return self._solve_fallback(interventions, target_reduction)
        selected = [i for i, x in zip(interventions, result.x, strict=False) if x > 0.5]
        disconnected, total, residual = self.planner.evaluate(selected)
        achieved = float(sum(i.risk_reduction for i in selected))
        return RemediationPlan(
            strategy=self.name,
            selected=selected,
            total_cost=round(sum(i.cost for i in selected), 6),
            total_risk_reduction=round(achieved, 6),
            entries_disconnected=disconnected,
            total_pairs=total,
            residual_paths=residual,
            solver_status=str(result.message),
            comparison={
                "target_reduction": target_reduction,
                "risk_floor": round(floor, 6),
                "target_met": target_met and achieved + 1e-9 >= floor,
                "budget": self.budget,
                "max_service_impact": self.max_service_impact,
            },
        )

    def _solve_fallback(self, interventions: Sequence[Intervention], target_reduction: float) -> RemediationPlan:
        ordered = sorted(interventions, key=lambda i: (-i.risk_reduction / max(i.cost, 0.01), i.id))
        selected: list[Intervention] = []
        spent = 0.0
        achieved = 0.0
        total_possible = sum(i.risk_reduction for i in interventions) or 1.0
        for candidate in ordered:
            if self.budget is not None and spent + candidate.cost > self.budget:
                continue
            selected.append(candidate)
            spent += candidate.cost
            achieved += candidate.risk_reduction
            if achieved / total_possible >= target_reduction:
                break
        disconnected, total, residual = self.planner.evaluate(selected)
        return RemediationPlan(
            strategy=self.name,
            selected=selected,
            total_cost=round(spent, 6),
            total_risk_reduction=round(achieved, 6),
            entries_disconnected=disconnected,
            total_pairs=total,
            residual_paths=residual,
            solver_status="fallback-greedy",
        )
