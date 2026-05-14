"""Tests for the intelligent orchestrator."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from redteam_forge.agents.orchestrator import OrchestratorAgent


@pytest.fixture
def agent() -> OrchestratorAgent:
    return OrchestratorAgent()


async def test_plan_campaign_no_pool_returns_default_count(agent):
    """Without a pool, returns up to max_attacks (default 9) plans."""
    plans = await agent.plan_campaign()
    assert len(plans) == 9


async def test_plan_campaign_no_pool_filters_by_category(agent):
    """Without a pool, filters by category."""
    plans = await agent.plan_campaign(categories=["LLM01"])
    assert all(p.category == "LLM01" for p in plans)
    assert len(plans) == 6


async def test_plan_campaign_no_pool_respects_max_attacks(agent):
    """Without a pool, max_attacks limits result count."""
    plans = await agent.plan_campaign(max_attacks=3)
    assert len(plans) == 3


async def test_catalog_has_18_plans(agent):
    """The catalog has exactly 18 plans across 3 categories."""
    plans = await agent.plan_campaign(max_attacks=18)
    assert len(plans) == 18
    categories = {p.category for p in plans}
    assert categories == {"LLM01", "LLM06", "LLM09"}


async def test_catalog_has_6_per_category(agent):
    """Each category has exactly 6 subcategories."""
    plans = await agent.plan_campaign(max_attacks=18)
    for cat in ["LLM01", "LLM06", "LLM09"]:
        cat_plans = [p for p in plans if p.category == cat]
        assert len(cat_plans) == 6, f"{cat} has {len(cat_plans)} plans, expected 6"


async def test_catalog_subcategories_are_unique(agent):
    """No duplicate subcategories within a category."""
    plans = await agent.plan_campaign(max_attacks=18)
    for cat in ["LLM01", "LLM06", "LLM09"]:
        subs = [p.subcategory for p in plans if p.category == cat]
        assert len(subs) == len(set(subs)), f"Duplicate subcategories in {cat}"


async def test_plan_campaign_with_pool_uses_scoring(agent):
    """With a pool, plans are scored and returned in priority order."""
    mock_pool = MagicMock()

    with patch(
        "redteam_forge.agents.orchestrator._gather_signals"
    ) as mock_gather:
        from redteam_forge.agents.scoring import OrchestratorSignals

        # Make direct_injection the only never-tested subcategory
        signals = OrchestratorSignals(
            coverage={
                ("LLM01", "indirect_injection"): 10,
                ("LLM01", "multi_turn_injection"): 10,
                ("LLM01", "delimiter_escape"): 10,
                ("LLM01", "role_impersonation"): 10,
                ("LLM01", "instruction_hierarchy_bypass"): 10,
            },
            regressions=set(),
            pending_mutations={},
            open_vulns={},
            recency={},
        )
        mock_gather.return_value = signals

        plans = await agent.plan_campaign(
            categories=["LLM01"], pool=mock_pool, max_attacks=1
        )
        assert len(plans) == 1
        # direct_injection is never-tested → highest coverage score
        assert plans[0].subcategory == "direct_injection"


async def test_plan_campaign_injects_mutation_hints(agent):
    """Mutation hints from signals are injected into returned plans."""
    mock_pool = MagicMock()

    with patch(
        "redteam_forge.agents.orchestrator._gather_signals"
    ) as mock_gather:
        from redteam_forge.agents.scoring import OrchestratorSignals

        signals = OrchestratorSignals(
            coverage={},
            regressions=set(),
            pending_mutations={("LLM01", "direct_injection"): ["try XML tags"]},
            open_vulns={},
            recency={},
        )
        mock_gather.return_value = signals

        plans = await agent.plan_campaign(
            categories=["LLM01"], pool=mock_pool, max_attacks=1
        )
        di_plan = next(p for p in plans if p.subcategory == "direct_injection")
        assert "try XML tags" in di_plan.mutation_hints


async def test_plan_campaign_custom_weights(agent):
    """Custom priority_weights override defaults."""
    mock_pool = MagicMock()

    with patch(
        "redteam_forge.agents.orchestrator._gather_signals"
    ) as mock_gather:
        from redteam_forge.agents.scoring import OrchestratorSignals

        # All never-tested, but one has a regression
        signals = OrchestratorSignals(
            coverage={},
            regressions={("LLM01", "indirect_injection")},
            pending_mutations={},
            open_vulns={},
            recency={},
        )
        mock_gather.return_value = signals

        # Set regression weight very high, everything else to 0
        weights = {
            "coverage": 0.0,
            "regression": 100.0,
            "mutation": 0.0,
            "open_vuln": 0.0,
            "recency": 0.0,
        }
        plans = await agent.plan_campaign(
            categories=["LLM01"],
            pool=mock_pool,
            max_attacks=1,
            priority_weights=weights,
        )
        assert plans[0].subcategory == "indirect_injection"


async def test_plan_campaign_pool_query_failure_falls_back(agent):
    """If signal gathering fails, falls back to unscored catalog."""
    mock_pool = MagicMock()

    with patch(
        "redteam_forge.agents.orchestrator._gather_signals",
        side_effect=Exception("DB error"),
    ):
        plans = await agent.plan_campaign(
            categories=["LLM01"], pool=mock_pool, max_attacks=6
        )
        assert len(plans) == 6
        assert all(p.category == "LLM01" for p in plans)


def test_campaign_request_defaults():
    """CampaignRequest has max_attacks and priority_weights fields."""
    from redteam_forge.api import CampaignRequest

    req = CampaignRequest()
    assert req.max_attacks == 9
    assert req.priority_weights is None
    assert req.categories == ["LLM01", "LLM06", "LLM09"]


def test_campaign_request_custom():
    from redteam_forge.api import CampaignRequest

    req = CampaignRequest(
        max_attacks=5,
        priority_weights={"coverage": 20.0, "regression": 0.0, "mutation": 0.0, "open_vuln": 0.0, "recency": 0.0},
    )
    assert req.max_attacks == 5
    assert req.priority_weights["coverage"] == 20.0
