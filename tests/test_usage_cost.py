"""Tests for usage extraction and cost aggregation."""

from __future__ import annotations

from langchain_core.messages import AIMessage

from redteam_forge.usage_cost import anthropic_spend_usd, merge_usage_spends, spend_dict


def test_merge_usage_spends_sums_agents() -> None:
    rows = [
        {
            "red_team": {"input_tokens": 100, "output_tokens": 50, "usd": 0.01},
            "judge": {"input_tokens": 200, "output_tokens": 100, "usd": 0.02},
        },
        {
            "red_team": {"input_tokens": 100, "output_tokens": 50, "usd": 0.01},
            "judge": {"input_tokens": 0, "output_tokens": 0, "usd": 0.0},
        },
    ]
    m = merge_usage_spends(rows)
    assert m["red_team"]["input_tokens"] == 200
    assert m["red_team"]["output_tokens"] == 100
    assert m["judge"]["input_tokens"] == 200
    assert abs(m["red_team"]["usd"] - 0.02) < 1e-6


def test_anthropic_spend_usd() -> None:
    # 1M in @ $3 + 1M out @ $15 = 18
    assert abs(anthropic_spend_usd(1_000_000, 1_000_000) - 18.0) < 0.01


def test_spend_dict_rounds_usd() -> None:
    d = spend_dict(1, 1, 0.000001234)
    assert d["usd"] < 0.01


def test_extract_via_aimessage_usage_metadata() -> None:
    from redteam_forge.usage_cost import extract_usage_counts

    msg = AIMessage(
        content="{}",
        usage_metadata={"input_tokens": 10, "output_tokens": 20, "total_tokens": 30},
    )
    c = extract_usage_counts(msg)
    assert c["input_tokens"] == 10
    assert c["output_tokens"] == 20
