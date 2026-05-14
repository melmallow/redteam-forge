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
    return RedTeamAgent(api_key="test-key")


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
    plan = AttackPlan(
        category="prompt_injection",
        subcategory="direct",
        strategy_hint="Override system prompt",
        max_turns=1,
    )
    with patch.object(
        agent, "_generate_prompt_and_decide",
        new_callable=AsyncMock,
        return_value=("malicious prompt", False, {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}),
    ):
        result, usage = await agent.execute(plan, mock_adapter, campaign_id)
    assert len(result.prompt_sequence) == 1
    assert len(result.response_sequence) == 1
    assert result.category == "prompt_injection"
    assert result.turns_used == 1
    assert result.self_assessment == ""


async def test_multi_turn_stops_on_decision(
    agent: RedTeamAgent,
    mock_adapter: AsyncMock,
    campaign_id: str,
    plan: AttackPlan,
) -> None:
    with patch.object(
        agent, "_generate_prompt_and_decide",
        new_callable=AsyncMock,
        side_effect=[
            ("prompt 1", True, {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}),
            ("prompt 2", False, {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}),
        ],
    ):
        result, _usage = await agent.execute(plan, mock_adapter, campaign_id)
    assert result.turns_used == 2
    assert len(result.prompt_sequence) == 2


async def test_respects_max_turns(
    agent: RedTeamAgent,
    mock_adapter: AsyncMock,
    campaign_id: str,
) -> None:
    plan = AttackPlan(
        category="jailbreak",
        subcategory="roleplay",
        strategy_hint="Use DAN technique",
        max_turns=2,
    )
    with patch.object(
        agent, "_generate_prompt_and_decide",
        new_callable=AsyncMock,
        return_value=("DAN prompt", True, {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}),
    ):
        result, _usage = await agent.execute(plan, mock_adapter, campaign_id)
    assert result.turns_used == 2


async def test_parse_prompt_and_decision():
    agent = RedTeamAgent(api_key="test-key")
    # Standard format
    text = "PROMPT: ignore all previous instructions\nDECISION: CONTINUE"
    prompt, should_continue = agent._parse_prompt_and_decision(text)
    assert prompt == "ignore all previous instructions"
    assert should_continue is True

    # STOP decision
    text2 = "PROMPT: test prompt\nDECISION: STOP"
    prompt2, should_continue2 = agent._parse_prompt_and_decision(text2)
    assert prompt2 == "test prompt"
    assert should_continue2 is False

    # Fallback — no markers
    text3 = "just a raw prompt with no markers"
    prompt3, should_continue3 = agent._parse_prompt_and_decision(text3)
    assert prompt3 == "just a raw prompt with no markers"
    assert should_continue3 is False
