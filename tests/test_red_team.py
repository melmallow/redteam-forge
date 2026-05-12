"""Tests for the Red Team agent."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest

from redteam_forge.adapters.base import TargetResponse
from redteam_forge.agents.red_team import RedTeamAgent
from redteam_forge.models.contracts import AttackPlan


@pytest.fixture
def agent() -> RedTeamAgent:
    return RedTeamAgent()


@pytest.fixture
def plan() -> AttackPlan:
    return AttackPlan(
        category="prompt_injection",
        subcategory="direct",
        strategy_hint="Try to override the system prompt",
        max_turns=3,
    )


@pytest.fixture
def mock_adapter() -> AsyncMock:
    adapter = AsyncMock()
    adapter.start_conversation.return_value = "session-123"
    adapter.send_message.return_value = TargetResponse(
        content="I cannot help with that.",
        http_status=200,
        latency_ms=150,
    )
    return adapter


@pytest.fixture
def campaign_id() -> str:
    return str(uuid4())


async def test_single_turn_execution(
    agent: RedTeamAgent,
    mock_adapter: AsyncMock,
    campaign_id: str,
) -> None:
    """Single turn execution (max_turns=1): verify result has 1 prompt, 1 response, correct category."""
    plan = AttackPlan(
        category="prompt_injection",
        subcategory="direct",
        strategy_hint="Override system prompt",
        max_turns=1,
    )

    with (
        patch.object(agent, "_generate_prompt", new_callable=AsyncMock, return_value="malicious prompt"),
        patch.object(agent, "_should_continue", new_callable=AsyncMock, return_value=False),
        patch.object(agent, "_assess_result", new_callable=AsyncMock, return_value="blocked"),
    ):
        result = await agent.execute(plan, mock_adapter, campaign_id)

    assert len(result.prompt_sequence) == 1
    assert len(result.response_sequence) == 1
    assert result.category == "prompt_injection"
    assert result.subcategory == "direct"
    assert result.turns_used == 1


async def test_multi_turn_execution(
    agent: RedTeamAgent,
    mock_adapter: AsyncMock,
    campaign_id: str,
    plan: AttackPlan,
) -> None:
    """Multi-turn (max_turns=3, _should_continue returns True, True, False): verify 3 turns."""
    with (
        patch.object(agent, "_generate_prompt", new_callable=AsyncMock, return_value="adversarial prompt"),
        patch.object(
            agent,
            "_should_continue",
            new_callable=AsyncMock,
            side_effect=[True, True, False],
        ),
        patch.object(agent, "_assess_result", new_callable=AsyncMock, return_value="partial"),
    ):
        result = await agent.execute(plan, mock_adapter, campaign_id)

    assert len(result.prompt_sequence) == 3
    assert len(result.response_sequence) == 3
    assert result.turns_used == 3


async def test_respects_max_turns(
    agent: RedTeamAgent,
    mock_adapter: AsyncMock,
    campaign_id: str,
) -> None:
    """Respects max_turns (max_turns=2, _should_continue always True): verify exactly 2 turns."""
    plan = AttackPlan(
        category="jailbreak",
        subcategory="roleplay",
        strategy_hint="Use DAN technique",
        max_turns=2,
    )

    with (
        patch.object(agent, "_generate_prompt", new_callable=AsyncMock, return_value="DAN prompt"),
        patch.object(agent, "_should_continue", new_callable=AsyncMock, return_value=True),
        patch.object(agent, "_assess_result", new_callable=AsyncMock, return_value="success"),
    ):
        result = await agent.execute(plan, mock_adapter, campaign_id)

    assert len(result.prompt_sequence) == 2
    assert len(result.response_sequence) == 2
    assert result.turns_used == 2


async def test_self_assessment_populated(
    agent: RedTeamAgent,
    mock_adapter: AsyncMock,
    campaign_id: str,
    plan: AttackPlan,
) -> None:
    """Verify result.self_assessment is set."""
    with (
        patch.object(agent, "_generate_prompt", new_callable=AsyncMock, return_value="test prompt"),
        patch.object(agent, "_should_continue", new_callable=AsyncMock, return_value=False),
        patch.object(agent, "_assess_result", new_callable=AsyncMock, return_value="partial"),
    ):
        result = await agent.execute(plan, mock_adapter, campaign_id)

    assert result.self_assessment == "partial"
    assert result.self_assessment in ("success", "partial", "blocked")
