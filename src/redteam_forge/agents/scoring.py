"""Deterministic scoring engine for orchestrator attack prioritization."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from redteam_forge.models.contracts import AttackPlan

DEFAULT_WEIGHTS: dict[str, float] = {
    "coverage": 10.0,
    "regression": 8.0,
    "mutation": 6.0,
    "open_vuln": 5.0,
    "recency": 3.0,
}


@dataclass
class OrchestratorSignals:
    coverage: dict[tuple[str, str], int] = field(default_factory=dict)
    regressions: set[tuple[str, str]] = field(default_factory=set)
    pending_mutations: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    open_vulns: dict[tuple[str, str], dict] = field(default_factory=dict)
    recency: dict[tuple[str, str], datetime] = field(default_factory=dict)


_SEVERITY_MULT: dict[str, float] = {
    "critical": 1.0,
    "high": 0.8,
    "medium": 0.5,
    "low": 0.2,
}


def _score_plan(
    plan: AttackPlan,
    signals: OrchestratorSignals,
    weights: dict[str, float],
    now: datetime,
) -> float:
    """Score a single attack plan against gathered DB signals."""
    score = 0.0
    key = (plan.category, plan.subcategory)

    # Coverage: inverse — fewer evals = higher score
    eval_count = signals.coverage.get(key, 0)
    if eval_count == 0:
        score += weights["coverage"] * 1.0
    elif eval_count < 5:
        score += weights["coverage"] * 0.5

    # Regression: binary boost
    if key in signals.regressions:
        score += weights["regression"]

    # Mutation: has unfollowed hints
    if key in signals.pending_mutations:
        score += weights["mutation"]

    # Open vulns: boost by max severity
    if key in signals.open_vulns:
        max_sev = signals.open_vulns[key].get("max_severity", "info")
        score += weights["open_vuln"] * _SEVERITY_MULT.get(max_sev, 0.3)

    # Recency: days since last test, capped at 1.0
    last_tested = signals.recency.get(key)
    if last_tested:
        days_ago = (now - last_tested).total_seconds() / 86400
        score += weights["recency"] * min(days_ago / 30.0, 1.0)
    else:
        score += weights["recency"]

    return score
