"""Circuit breaker — pauses campaigns when cost accumulates without signal."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class CampaignHealth:
    ok: bool
    reason: str | None
    total_spent: float
    signal_count: int
    consecutive_pass: int
    signal_ratio: float  # signals per dollar, 0 if nothing spent


# Minimum spend before signal-ratio check activates (avoids tripping on first PASS)
_SIGNAL_RATIO_FLOOR_USD = 1.0


def sum_usage_usd(usage: dict) -> float:
    """Sum USD across all agents in a _usage dict."""
    total = 0.0
    for agent_data in usage.values():
        if isinstance(agent_data, dict):
            total += float(agent_data.get("usd", 0.0))
    return total


def evaluate_health(
    *,
    verdicts: list[str],
    usages: list[dict],
    budget_limit_usd: float | None,
    max_consecutive_pass: int,
    min_signal_ratio: float,
) -> CampaignHealth:
    """Evaluate campaign health from verdict results and usage data.

    This is a pure function — no DB access. The caller queries the DB
    and passes the data in.
    """
    if not verdicts:
        return CampaignHealth(
            ok=True, reason=None, total_spent=0.0,
            signal_count=0, consecutive_pass=0, signal_ratio=0.0,
        )

    total_spent = sum(sum_usage_usd(u) for u in usages)
    signal_count = sum(1 for v in verdicts if v in ("fail", "partial"))

    # Count consecutive PASS verdicts at the tail
    consecutive_pass = 0
    for v in reversed(verdicts):
        if v == "pass":
            consecutive_pass += 1
        else:
            break

    signal_ratio = signal_count / total_spent if total_spent > 0 else 0.0

    # Check trip conditions (any one triggers)
    reason = None

    if budget_limit_usd is not None and total_spent >= budget_limit_usd:
        reason = (
            f"Budget limit of ${budget_limit_usd:.2f} reached "
            f"(${total_spent:.2f} spent)"
        )

    if reason is None and max_consecutive_pass > 0 and consecutive_pass >= max_consecutive_pass:
        reason = (
            f"{consecutive_pass} consecutive tests passed without finding "
            f"vulnerabilities — cost accumulating without signal"
        )

    if (
        reason is None
        and min_signal_ratio > 0
        and total_spent >= _SIGNAL_RATIO_FLOOR_USD
        and signal_ratio < min_signal_ratio
    ):
        reason = (
            f"Signal-to-cost ratio ({signal_ratio:.2f} findings/$) dropped "
            f"below minimum threshold ({min_signal_ratio:.2f})"
        )

    return CampaignHealth(
        ok=reason is None,
        reason=reason,
        total_spent=round(total_spent, 4),
        signal_count=signal_count,
        consecutive_pass=consecutive_pass,
        signal_ratio=round(signal_ratio, 4),
    )


from redteam_forge.db.connection import load_campaign_health_data


async def check_campaign_health(pool, campaign_id: str) -> CampaignHealth:
    """Query DB and evaluate campaign health. Main entry point for pipeline."""
    data = await load_campaign_health_data(pool, campaign_id)
    return evaluate_health(
        verdicts=data["verdicts"],
        usages=data["usages"],
        budget_limit_usd=data["budget_limit_usd"],
        max_consecutive_pass=data["max_consecutive_pass"],
        min_signal_ratio=data["min_signal_ratio"],
    )
