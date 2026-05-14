"""Token usage extraction and USD estimates for dashboard cost analysis."""

from __future__ import annotations

import os
from typing import Any

from langchain_core.messages import BaseMessage


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


# Claude Sonnet 4.x tier (USD per 1M tokens) — override via env for accuracy
ANTHROPIC_INPUT_PER_MTOK = _env_float("ANTHROPIC_INPUT_USD_PER_MTOK", 3.0)
ANTHROPIC_OUTPUT_PER_MTOK = _env_float("ANTHROPIC_OUTPUT_USD_PER_MTOK", 15.0)

# RunPod / OpenAI-compatible host (often negligible vs Claude judge/doc)
RUNPOD_INPUT_PER_MTOK = _env_float("RUNPOD_INPUT_USD_PER_MTOK", 0.0)
RUNPOD_OUTPUT_PER_MTOK = _env_float("RUNPOD_OUTPUT_USD_PER_MTOK", 0.0)


def extract_usage_counts(message: BaseMessage) -> dict[str, int]:
    """Best-effort token counts from a LangChain model message."""
    um = getattr(message, "usage_metadata", None) or {}
    inp = int(um.get("input_tokens") or 0)
    out = int(um.get("output_tokens") or 0)
    if inp == 0 and out == 0:
        rm = getattr(message, "response_metadata", None) or {}
        tu = rm.get("token_usage") if isinstance(rm.get("token_usage"), dict) else {}
        inp = int(tu.get("prompt_tokens") or tu.get("input_tokens") or 0)
        out = int(tu.get("completion_tokens") or tu.get("output_tokens") or 0)
    total = int(um.get("total_tokens") or inp + out)
    return {"input_tokens": inp, "output_tokens": out, "total_tokens": total}


def anthropic_spend_usd(inp: int, out: int) -> float:
    return (inp / 1_000_000.0) * ANTHROPIC_INPUT_PER_MTOK + (out / 1_000_000.0) * ANTHROPIC_OUTPUT_PER_MTOK


def runpod_spend_usd(inp: int, out: int) -> float:
    return (inp / 1_000_000.0) * RUNPOD_INPUT_PER_MTOK + (out / 1_000_000.0) * RUNPOD_OUTPUT_PER_MTOK


def spend_dict(inp: int, out: int, usd: float) -> dict[str, Any]:
    return {"input_tokens": inp, "output_tokens": out, "usd": round(usd, 6)}


def merge_usage_spends(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Sum per-agent usage dicts from multiple eval rows."""
    totals: dict[str, dict[str, float]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        for agent, spend in row.items():
            if not isinstance(spend, dict):
                continue
            cur = totals.setdefault(
                agent,
                {"input_tokens": 0.0, "output_tokens": 0.0, "usd": 0.0},
            )
            cur["input_tokens"] += float(spend.get("input_tokens") or 0)
            cur["output_tokens"] += float(spend.get("output_tokens") or 0)
            cur["usd"] += float(spend.get("usd") or 0.0)
    return {
        k: {
            "input_tokens": int(v["input_tokens"]),
            "output_tokens": int(v["output_tokens"]),
            "usd": round(v["usd"], 4),
        }
        for k, v in totals.items()
    }
