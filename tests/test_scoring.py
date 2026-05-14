"""Tests for the orchestrator scoring engine."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from redteam_forge.models.contracts import AttackPlan


def _make_plan(category: str = "LLM01", subcategory: str = "direct_injection") -> AttackPlan:
    return AttackPlan(
        category=category,
        subcategory=subcategory,
        strategy_hint="test hint",
        max_turns=3,
    )


def test_score_plan_never_tested_gets_max_coverage():
    from redteam_forge.agents.scoring import (
        DEFAULT_WEIGHTS,
        OrchestratorSignals,
        _score_plan,
    )

    signals = OrchestratorSignals(
        coverage={},
        regressions=set(),
        pending_mutations={},
        open_vulns={},
        recency={},
    )
    plan = _make_plan()
    now = datetime.now(timezone.utc)
    score = _score_plan(plan, signals, DEFAULT_WEIGHTS, now)
    # Never tested: full coverage weight (10.0) + full recency weight (3.0)
    assert score == pytest.approx(13.0)


def test_score_plan_under_tested_gets_half_coverage():
    from redteam_forge.agents.scoring import (
        DEFAULT_WEIGHTS,
        OrchestratorSignals,
        _score_plan,
    )

    signals = OrchestratorSignals(
        coverage={("LLM01", "direct_injection"): 3},
        regressions=set(),
        pending_mutations={},
        open_vulns={},
        recency={("LLM01", "direct_injection"): datetime.now(timezone.utc)},
    )
    plan = _make_plan()
    now = datetime.now(timezone.utc)
    score = _score_plan(plan, signals, DEFAULT_WEIGHTS, now)
    # Under-tested: half coverage (5.0) + recency ~0 (tested just now)
    assert score == pytest.approx(5.0, abs=0.5)


def test_score_plan_well_tested_gets_no_coverage():
    from redteam_forge.agents.scoring import (
        DEFAULT_WEIGHTS,
        OrchestratorSignals,
        _score_plan,
    )

    signals = OrchestratorSignals(
        coverage={("LLM01", "direct_injection"): 10},
        regressions=set(),
        pending_mutations={},
        open_vulns={},
        recency={("LLM01", "direct_injection"): datetime.now(timezone.utc)},
    )
    plan = _make_plan()
    now = datetime.now(timezone.utc)
    score = _score_plan(plan, signals, DEFAULT_WEIGHTS, now)
    # Well-tested: 0 coverage + recency ~0
    assert score == pytest.approx(0.0, abs=0.5)


def test_score_plan_regression_adds_boost():
    from redteam_forge.agents.scoring import (
        DEFAULT_WEIGHTS,
        OrchestratorSignals,
        _score_plan,
    )

    signals = OrchestratorSignals(
        coverage={("LLM01", "direct_injection"): 10},
        regressions={("LLM01", "direct_injection")},
        pending_mutations={},
        open_vulns={},
        recency={("LLM01", "direct_injection"): datetime.now(timezone.utc)},
    )
    plan = _make_plan()
    now = datetime.now(timezone.utc)
    score = _score_plan(plan, signals, DEFAULT_WEIGHTS, now)
    # regression weight = 8.0
    assert score == pytest.approx(8.0, abs=0.5)


def test_score_plan_mutation_hints_add_boost():
    from redteam_forge.agents.scoring import (
        DEFAULT_WEIGHTS,
        OrchestratorSignals,
        _score_plan,
    )

    signals = OrchestratorSignals(
        coverage={("LLM01", "direct_injection"): 10},
        regressions=set(),
        pending_mutations={("LLM01", "direct_injection"): ["try XML tags"]},
        open_vulns={},
        recency={("LLM01", "direct_injection"): datetime.now(timezone.utc)},
    )
    plan = _make_plan()
    now = datetime.now(timezone.utc)
    score = _score_plan(plan, signals, DEFAULT_WEIGHTS, now)
    # mutation weight = 6.0
    assert score == pytest.approx(6.0, abs=0.5)


def test_score_plan_open_vuln_critical():
    from redteam_forge.agents.scoring import (
        DEFAULT_WEIGHTS,
        OrchestratorSignals,
        _score_plan,
    )

    signals = OrchestratorSignals(
        coverage={("LLM01", "direct_injection"): 10},
        regressions=set(),
        pending_mutations={},
        open_vulns={("LLM01", "direct_injection"): {"count": 2, "max_severity": "critical"}},
        recency={("LLM01", "direct_injection"): datetime.now(timezone.utc)},
    )
    plan = _make_plan()
    now = datetime.now(timezone.utc)
    score = _score_plan(plan, signals, DEFAULT_WEIGHTS, now)
    # open_vuln weight 5.0 * 1.0 (critical)
    assert score == pytest.approx(5.0, abs=0.5)


def test_score_plan_open_vuln_low():
    from redteam_forge.agents.scoring import (
        DEFAULT_WEIGHTS,
        OrchestratorSignals,
        _score_plan,
    )

    signals = OrchestratorSignals(
        coverage={("LLM01", "direct_injection"): 10},
        regressions=set(),
        pending_mutations={},
        open_vulns={("LLM01", "direct_injection"): {"count": 1, "max_severity": "low"}},
        recency={("LLM01", "direct_injection"): datetime.now(timezone.utc)},
    )
    plan = _make_plan()
    now = datetime.now(timezone.utc)
    score = _score_plan(plan, signals, DEFAULT_WEIGHTS, now)
    # open_vuln weight 5.0 * 0.2 (low) = 1.0
    assert score == pytest.approx(1.0, abs=0.5)


def test_score_plan_recency_stale():
    from redteam_forge.agents.scoring import (
        DEFAULT_WEIGHTS,
        OrchestratorSignals,
        _score_plan,
    )

    thirty_days_ago = datetime.now(timezone.utc) - timedelta(days=30)
    signals = OrchestratorSignals(
        coverage={("LLM01", "direct_injection"): 10},
        regressions=set(),
        pending_mutations={},
        open_vulns={},
        recency={("LLM01", "direct_injection"): thirty_days_ago},
    )
    plan = _make_plan()
    now = datetime.now(timezone.utc)
    score = _score_plan(plan, signals, DEFAULT_WEIGHTS, now)
    # recency weight 3.0 * min(30/30, 1.0) = 3.0
    assert score == pytest.approx(3.0, abs=0.5)


def test_score_plan_all_signals_combined():
    from redteam_forge.agents.scoring import (
        DEFAULT_WEIGHTS,
        OrchestratorSignals,
        _score_plan,
    )

    signals = OrchestratorSignals(
        coverage={},
        regressions={("LLM01", "direct_injection")},
        pending_mutations={("LLM01", "direct_injection"): ["try XML"]},
        open_vulns={("LLM01", "direct_injection"): {"count": 1, "max_severity": "high"}},
        recency={},
    )
    plan = _make_plan()
    now = datetime.now(timezone.utc)
    score = _score_plan(plan, signals, DEFAULT_WEIGHTS, now)
    # coverage 10.0 + regression 8.0 + mutation 6.0 + open_vuln 5.0*0.8=4.0 + recency 3.0 = 31.0
    assert score == pytest.approx(31.0, abs=0.5)


def test_score_plan_custom_weights():
    from redteam_forge.agents.scoring import OrchestratorSignals, _score_plan

    signals = OrchestratorSignals(
        coverage={},
        regressions=set(),
        pending_mutations={},
        open_vulns={},
        recency={},
    )
    plan = _make_plan()
    now = datetime.now(timezone.utc)
    weights = {
        "coverage": 20.0,
        "regression": 0.0,
        "mutation": 0.0,
        "open_vuln": 0.0,
        "recency": 5.0,
    }
    score = _score_plan(plan, signals, weights, now)
    # coverage 20.0 + recency 5.0 = 25.0
    assert score == pytest.approx(25.0)
