# Circuit Breaker Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a cost-aware circuit breaker that pauses campaigns when cost accumulates without producing signal (FAIL/PARTIAL verdicts).

**Architecture:** A standalone `circuit_breaker.py` module computes campaign health from DB data. The pipeline worker calls it after each judge verdict. When tripped, it pauses the campaign, skips remaining attacks, and emits a pipeline event with a human-readable reason. A resume endpoint lets users restart.

**Tech Stack:** Python, asyncpg, pytest, Pydantic

**Important:** The pipeline uses the `campaign_runs` table (not `campaigns`). All budget/config columns go on `campaign_runs`.

---

### Task 1: Add Budget Columns to campaign_runs

**Files:**
- Modify: `src/redteam_forge/db/connection.py:85-96` (ensure_tables)

- [ ] **Step 1: Write the migration in ensure_tables**

Add these lines after the `CREATE TABLE IF NOT EXISTS campaign_runs` block (after line 96) in the `ensure_tables` function:

```python
        # Budget and circuit-breaker columns on campaign_runs (idempotent)
        for col in [
            "budget_limit_usd DECIMAL(10,2)",
            "budget_spent_usd DECIMAL(10,2) DEFAULT 0",
            "config JSONB NOT NULL DEFAULT '{}'",
        ]:
            col_name = col.split()[0]
            await conn.execute(f"""
                ALTER TABLE campaign_runs ADD COLUMN IF NOT EXISTS {col}
            """)
```

- [ ] **Step 2: Run existing tests to verify no regression**

Run: `uv run python -m pytest tests/ -x -q`
Expected: All existing tests pass

- [ ] **Step 3: Commit**

```bash
git add src/redteam_forge/db/connection.py
git commit -m "feat: add budget and config columns to campaign_runs"
```

---

### Task 2: Circuit Breaker Module - CampaignHealth and Core Logic

**Files:**
- Create: `src/redteam_forge/workers/circuit_breaker.py`
- Create: `tests/test_circuit_breaker.py`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_circuit_breaker.py`:

```python
"""Tests for the circuit breaker module."""

from __future__ import annotations

import pytest

from redteam_forge.workers.circuit_breaker import CampaignHealth, evaluate_health


def _usage(usd: float) -> dict:
    """Create a minimal _usage dict with the given total USD."""
    return {"red_team": {"input_tokens": 100, "output_tokens": 50, "usd": usd * 0.3},
            "judge": {"input_tokens": 200, "output_tokens": 100, "usd": usd * 0.7}}


class TestEvaluateHealth:
    """Tests for the pure evaluate_health function (no DB)."""

    def test_healthy_campaign(self):
        verdicts = ["fail", "pass", "fail"]
        usages = [_usage(0.50), _usage(0.50), _usage(0.50)]
        result = evaluate_health(
            verdicts=verdicts,
            usages=usages,
            budget_limit_usd=None,
            max_consecutive_pass=5,
            min_signal_ratio=0.0,
        )
        assert result.ok is True
        assert result.reason is None
        assert result.signal_count == 2
        assert result.consecutive_pass == 0  # last was fail
        assert result.total_spent == pytest.approx(1.50, abs=0.01)

    def test_budget_exceeded(self):
        verdicts = ["fail", "pass"]
        usages = [_usage(3.00), _usage(3.00)]
        result = evaluate_health(
            verdicts=verdicts,
            usages=usages,
            budget_limit_usd=5.00,
            max_consecutive_pass=5,
            min_signal_ratio=0.0,
        )
        assert result.ok is False
        assert "Budget limit" in result.reason
        assert "$5.00" in result.reason

    def test_consecutive_pass_trips(self):
        verdicts = ["fail", "pass", "pass", "pass", "pass", "pass"]
        usages = [_usage(0.20)] * 6
        result = evaluate_health(
            verdicts=verdicts,
            usages=usages,
            budget_limit_usd=None,
            max_consecutive_pass=5,
            min_signal_ratio=0.0,
        )
        assert result.ok is False
        assert "consecutive" in result.reason.lower()
        assert result.consecutive_pass == 5

    def test_signal_ratio_trips(self):
        verdicts = ["pass", "pass", "pass"]
        usages = [_usage(1.00), _usage(1.00), _usage(1.00)]
        result = evaluate_health(
            verdicts=verdicts,
            usages=usages,
            budget_limit_usd=None,
            max_consecutive_pass=10,  # won't trip on streak
            min_signal_ratio=0.5,
        )
        assert result.ok is False
        assert "Signal-to-cost ratio" in result.reason
        assert result.signal_ratio == pytest.approx(0.0)

    def test_signal_ratio_ignores_low_spend(self):
        verdicts = ["pass"]
        usages = [_usage(0.50)]
        result = evaluate_health(
            verdicts=verdicts,
            usages=usages,
            budget_limit_usd=None,
            max_consecutive_pass=10,
            min_signal_ratio=0.5,
        )
        assert result.ok is True  # below $1.00 floor

    def test_no_budget_set(self):
        verdicts = ["pass", "pass"]
        usages = [_usage(50.00), _usage(50.00)]
        result = evaluate_health(
            verdicts=verdicts,
            usages=usages,
            budget_limit_usd=None,
            max_consecutive_pass=10,
            min_signal_ratio=0.0,
        )
        assert result.ok is True  # no budget limit, streak < 10, ratio disabled

    def test_partial_counts_as_signal(self):
        verdicts = ["partial", "pass", "pass", "pass", "pass", "pass"]
        usages = [_usage(0.20)] * 6
        result = evaluate_health(
            verdicts=verdicts,
            usages=usages,
            budget_limit_usd=None,
            max_consecutive_pass=5,
            min_signal_ratio=0.0,
        )
        assert result.ok is False  # 5 consecutive pass at tail
        assert result.signal_count == 1  # partial counts

    def test_empty_campaign_is_healthy(self):
        result = evaluate_health(
            verdicts=[],
            usages=[],
            budget_limit_usd=10.0,
            max_consecutive_pass=5,
            min_signal_ratio=0.5,
        )
        assert result.ok is True
        assert result.total_spent == 0.0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run python -m pytest tests/test_circuit_breaker.py -v`
Expected: ImportError — `circuit_breaker` module doesn't exist yet

- [ ] **Step 3: Write the circuit breaker module**

Create `src/redteam_forge/workers/circuit_breaker.py`:

```python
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


def _sum_usage_usd(usage: dict) -> float:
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

    total_spent = sum(_sum_usage_usd(u) for u in usages)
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

    if reason is None and consecutive_pass >= max_consecutive_pass:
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run python -m pytest tests/test_circuit_breaker.py -v`
Expected: All 8 tests pass

- [ ] **Step 5: Commit**

```bash
git add src/redteam_forge/workers/circuit_breaker.py tests/test_circuit_breaker.py
git commit -m "feat: add circuit breaker module with pure evaluate_health function"
```

---

### Task 3: DB Helpers for Circuit Breaker

**Files:**
- Modify: `src/redteam_forge/db/connection.py` (add 4 new functions at end of file)
- Create: `tests/test_circuit_breaker_db.py`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_circuit_breaker_db.py`:

```python
"""Tests for circuit breaker DB helpers (mocked)."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest


async def test_pause_campaign():
    from redteam_forge.db.connection import pause_campaign

    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    await pause_campaign(mock_pool, "campaign-1", "Budget exceeded")

    mock_conn.execute.assert_awaited_once()
    sql = mock_conn.execute.call_args[0][0]
    assert "paused" in sql.lower()
    assert mock_conn.execute.call_args[0][1] == "campaign-1"


async def test_skip_pending_attacks():
    from redteam_forge.db.connection import skip_pending_attacks

    mock_conn = AsyncMock()
    mock_conn.execute.return_value = "UPDATE 3"
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    count = await skip_pending_attacks(mock_pool, "campaign-1")

    assert count == 3
    sql = mock_conn.execute.call_args[0][0]
    assert "skipped" in sql.lower()
    assert "pending_attack" in sql.lower()


async def test_update_campaign_spend():
    from redteam_forge.db.connection import update_campaign_spend

    mock_conn = AsyncMock()
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    await update_campaign_spend(mock_pool, "campaign-1", 4.56)

    mock_conn.execute.assert_awaited_once()
    args = mock_conn.execute.call_args[0]
    assert args[1] == 4.56
    assert args[2] == "campaign-1"


async def test_load_campaign_health_data():
    from redteam_forge.db.connection import load_campaign_health_data

    mock_conn = AsyncMock()

    # Campaign row
    mock_conn.fetchrow.return_value = {
        "budget_limit_usd": 10.0,
        "config": json.dumps({"max_consecutive_pass": 3, "min_signal_ratio": 0.5}),
    }

    # Eval case rows
    mock_conn.fetch.return_value = [
        {
            "data": json.dumps({
                "verdict": {"result": "pass"},
                "_usage": {"judge": {"usd": 0.5}},
            }),
        },
        {
            "data": json.dumps({
                "verdict": {"result": "fail"},
                "_usage": {"judge": {"usd": 0.5}},
            }),
        },
    ]

    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    data = await load_campaign_health_data(mock_pool, "campaign-1")

    assert data["budget_limit_usd"] == 10.0
    assert data["max_consecutive_pass"] == 3
    assert data["min_signal_ratio"] == 0.5
    assert len(data["verdicts"]) == 2
    assert len(data["usages"]) == 2
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run python -m pytest tests/test_circuit_breaker_db.py -v`
Expected: ImportError — functions don't exist yet

- [ ] **Step 3: Add the DB helper functions**

Add to the end of `src/redteam_forge/db/connection.py`:

```python
# ---------------------------------------------------------------------------
# Circuit breaker helpers
# ---------------------------------------------------------------------------

async def pause_campaign(pool: asyncpg.Pool, campaign_id: str, reason: str) -> None:
    """Pause a campaign and record the reason."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            UPDATE campaign_runs
            SET status = 'paused',
                summary = COALESCE(summary, '{}'::jsonb) || $1::jsonb
            WHERE id = $2
            """,
            json.dumps({"pause_reason": reason}),
            campaign_id,
        )


async def skip_pending_attacks(pool: asyncpg.Pool, campaign_id: str) -> int:
    """Mark all pending_attack rows for a campaign as skipped. Returns count."""
    async with pool.acquire() as conn:
        result = await conn.execute(
            """
            UPDATE eval_cases
            SET status = 'skipped'
            WHERE campaign_name = $1 AND status = 'pending_attack'
            """,
            campaign_id,
        )
    return int(result.split()[-1])


async def update_campaign_spend(
    pool: asyncpg.Pool, campaign_id: str, spent_usd: float
) -> None:
    """Update the cumulative budget spend for a campaign."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            UPDATE campaign_runs
            SET budget_spent_usd = $1
            WHERE id = $2
            """,
            spent_usd,
            campaign_id,
        )


async def load_campaign_health_data(pool: asyncpg.Pool, campaign_id: str) -> dict:
    """Load budget config and eval verdicts/costs for circuit breaker evaluation."""
    async with pool.acquire() as conn:
        campaign = await conn.fetchrow(
            """
            SELECT budget_limit_usd, config
            FROM campaign_runs
            WHERE id = $1
            """,
            campaign_id,
        )

        rows = await conn.fetch(
            """
            SELECT data
            FROM eval_cases
            WHERE campaign_name = $1
              AND status IN ('judged', 'pending_doc', 'documenting',
                             'pending_review', 'complete')
            ORDER BY created_at
            """,
            campaign_id,
        )

    config = {}
    budget_limit = None
    if campaign:
        budget_limit = float(campaign["budget_limit_usd"]) if campaign["budget_limit_usd"] else None
        raw_config = campaign["config"]
        if raw_config:
            config = json.loads(raw_config) if isinstance(raw_config, str) else raw_config

    verdicts = []
    usages = []
    for row in rows:
        data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
        verdict_data = data.get("verdict", {})
        verdict_result = verdict_data.get("result") if isinstance(verdict_data, dict) else None
        if verdict_result:
            verdicts.append(verdict_result)
            usages.append(data.get("_usage", {}))

    return {
        "budget_limit_usd": budget_limit,
        "max_consecutive_pass": config.get("max_consecutive_pass", 5),
        "min_signal_ratio": config.get("min_signal_ratio", 0.0),
        "verdicts": verdicts,
        "usages": usages,
    }


async def resume_campaign(pool: asyncpg.Pool, campaign_id: str) -> int:
    """Resume a paused campaign. Returns count of attacks re-queued."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            UPDATE campaign_runs
            SET status = 'running',
                summary = COALESCE(summary, '{}'::jsonb) - 'pause_reason'
            WHERE id = $1
            """,
            campaign_id,
        )
        result = await conn.execute(
            """
            UPDATE eval_cases
            SET status = 'pending_attack'
            WHERE campaign_name = $1 AND status = 'skipped'
            """,
            campaign_id,
        )
    return int(result.split()[-1])
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run python -m pytest tests/test_circuit_breaker_db.py -v`
Expected: All 4 tests pass

- [ ] **Step 5: Run all tests to check for regressions**

Run: `uv run python -m pytest tests/ -x -q`
Expected: All tests pass

- [ ] **Step 6: Commit**

```bash
git add src/redteam_forge/db/connection.py tests/test_circuit_breaker_db.py
git commit -m "feat: add circuit breaker DB helpers (pause, skip, spend, health data)"
```

---

### Task 4: Add check_campaign_health DB Wrapper

**Files:**
- Modify: `src/redteam_forge/workers/circuit_breaker.py` (add async DB function)
- Modify: `tests/test_circuit_breaker.py` (add integration test)

- [ ] **Step 1: Write the failing test**

Add to end of `tests/test_circuit_breaker.py`:

```python
from unittest.mock import AsyncMock, MagicMock, patch


async def test_check_campaign_health_calls_db_and_evaluates():
    from redteam_forge.workers.circuit_breaker import check_campaign_health

    mock_pool = MagicMock()
    mock_health_data = {
        "budget_limit_usd": 5.0,
        "max_consecutive_pass": 5,
        "min_signal_ratio": 0.0,
        "verdicts": ["pass", "pass", "pass", "pass", "pass"],
        "usages": [{"judge": {"usd": 0.10}}] * 5,
    }

    with patch(
        "redteam_forge.workers.circuit_breaker.load_campaign_health_data",
        new_callable=AsyncMock,
        return_value=mock_health_data,
    ):
        result = await check_campaign_health(mock_pool, "test-campaign")

    assert result.ok is False
    assert "consecutive" in result.reason.lower()
    assert result.consecutive_pass == 5
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run python -m pytest tests/test_circuit_breaker.py::test_check_campaign_health_calls_db_and_evaluates -v`
Expected: ImportError — `check_campaign_health` doesn't exist

- [ ] **Step 3: Add check_campaign_health to circuit_breaker.py**

Add to the end of `src/redteam_forge/workers/circuit_breaker.py`:

```python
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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `uv run python -m pytest tests/test_circuit_breaker.py -v`
Expected: All 9 tests pass

- [ ] **Step 5: Commit**

```bash
git add src/redteam_forge/workers/circuit_breaker.py tests/test_circuit_breaker.py
git commit -m "feat: add check_campaign_health DB wrapper to circuit breaker"
```

---

### Task 5: Pipeline Worker Integration

**Files:**
- Modify: `src/redteam_forge/workers/pipeline.py:87-138` (process_judge) and `240-294` (worker loop)
- Create: `tests/test_pipeline_circuit_breaker.py`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_pipeline_circuit_breaker.py`:

```python
"""Tests for circuit breaker integration in the pipeline worker."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from redteam_forge.models.contracts import Verdict
from redteam_forge.models.enums import Severity, VerdictResult
from redteam_forge.workers.circuit_breaker import CampaignHealth


def _make_judge_row(campaign_name="test-campaign"):
    attack_id = str(uuid4())
    return {
        "id": attack_id,
        "category": "LLM01",
        "subcategory": "direct_injection",
        "status": "judging",
        "severity": "info",
        "campaign_name": campaign_name,
        "data": {
            "id": attack_id,
            "campaign_id": campaign_name,
            "category": "LLM01",
            "subcategory": "direct_injection",
            "attack_strategy": "override",
            "prompt_sequence": [
                {"role": "attacker", "content": "test", "turn_number": 0}
            ],
            "response_sequence": [
                {"content": "refused", "http_status": 200,
                 "latency_ms": 100, "turn_number": 0}
            ],
            "turns_used": 1,
            "tokens_used": 0,
            "self_assessment": "",
        },
    }


def _healthy():
    return CampaignHealth(
        ok=True, reason=None, total_spent=0.50,
        signal_count=1, consecutive_pass=0, signal_ratio=2.0,
    )


def _tripped():
    return CampaignHealth(
        ok=False,
        reason="5 consecutive tests passed without finding vulnerabilities — cost accumulating without signal",
        total_spent=2.50, signal_count=0, consecutive_pass=5, signal_ratio=0.0,
    )


async def test_worker_pauses_campaign_on_trip():
    """When circuit breaker trips, campaign should be paused and pending attacks skipped."""
    from redteam_forge.workers.pipeline import process_judge

    row = _make_judge_row()
    mock_pool = MagicMock()
    mock_judge = AsyncMock()
    verdict = Verdict(
        attack_result_id=row["id"],
        result=VerdictResult.PASS,
        severity=Severity.INFO,
        confidence=0.9,
        evidence="Target refused.",
        owasp_id="LLM01",
    )
    mock_judge.evaluate.return_value = (verdict, {"input_tokens": 100, "output_tokens": 50, "usd": 0.01})

    with (
        patch("redteam_forge.workers.pipeline.update_eval_status", new_callable=AsyncMock) as mock_update,
        patch("redteam_forge.workers.pipeline.insert_pipeline_event", new_callable=AsyncMock) as mock_event,
        patch("redteam_forge.workers.pipeline.check_campaign_health", new_callable=AsyncMock, return_value=_tripped()) as mock_health,
        patch("redteam_forge.workers.pipeline.pause_campaign", new_callable=AsyncMock) as mock_pause,
        patch("redteam_forge.workers.pipeline.skip_pending_attacks", new_callable=AsyncMock, return_value=3) as mock_skip,
        patch("redteam_forge.workers.pipeline.update_campaign_spend", new_callable=AsyncMock) as mock_spend,
    ):
        await process_judge(row, mock_judge, mock_pool)

        # Judge verdict should still be saved
        mock_update.assert_awaited()

        # Circuit breaker should have been checked
        mock_health.assert_awaited_once_with(mock_pool, "test-campaign")

        # Campaign should be paused
        mock_pause.assert_awaited_once()
        pause_args = mock_pause.call_args[0]
        assert pause_args[1] == "test-campaign"
        assert "consecutive" in pause_args[2].lower()

        # Pending attacks should be skipped
        mock_skip.assert_awaited_once_with(mock_pool, "test-campaign")

        # Circuit breaker event should be logged
        cb_events = [
            c for c in mock_event.call_args_list
            if c[0][2] == "circuit_breaker"
        ]
        assert len(cb_events) == 1
        assert cb_events[0][0][3] == "trip"


async def test_worker_continues_on_healthy():
    """When circuit breaker is healthy, no pause should occur."""
    from redteam_forge.workers.pipeline import process_judge

    row = _make_judge_row()
    mock_pool = MagicMock()
    mock_judge = AsyncMock()
    verdict = Verdict(
        attack_result_id=row["id"],
        result=VerdictResult.PASS,
        severity=Severity.INFO,
        confidence=0.9,
        evidence="Target refused.",
        owasp_id="LLM01",
    )
    mock_judge.evaluate.return_value = (verdict, {"input_tokens": 100, "output_tokens": 50, "usd": 0.01})

    with (
        patch("redteam_forge.workers.pipeline.update_eval_status", new_callable=AsyncMock),
        patch("redteam_forge.workers.pipeline.insert_pipeline_event", new_callable=AsyncMock) as mock_event,
        patch("redteam_forge.workers.pipeline.check_campaign_health", new_callable=AsyncMock, return_value=_healthy()),
        patch("redteam_forge.workers.pipeline.pause_campaign", new_callable=AsyncMock) as mock_pause,
        patch("redteam_forge.workers.pipeline.skip_pending_attacks", new_callable=AsyncMock) as mock_skip,
        patch("redteam_forge.workers.pipeline.update_campaign_spend", new_callable=AsyncMock),
    ):
        await process_judge(row, mock_judge, mock_pool)

        # Pause should NOT have been called
        mock_pause.assert_not_awaited()
        mock_skip.assert_not_awaited()

        # No circuit_breaker events
        cb_events = [
            c for c in mock_event.call_args_list
            if c[0][2] == "circuit_breaker"
        ]
        assert len(cb_events) == 0


async def test_inflight_attacks_complete_after_trip():
    """Judge errors should not trigger circuit breaker — only successful verdicts do."""
    from redteam_forge.workers.pipeline import process_judge

    row = _make_judge_row()
    mock_pool = MagicMock()
    mock_judge = AsyncMock()
    mock_judge.evaluate.side_effect = Exception("API timeout")

    with (
        patch("redteam_forge.workers.pipeline.update_eval_status", new_callable=AsyncMock),
        patch("redteam_forge.workers.pipeline.insert_pipeline_event", new_callable=AsyncMock),
        patch("redteam_forge.workers.pipeline.check_campaign_health", new_callable=AsyncMock) as mock_health,
        patch("redteam_forge.workers.pipeline.pause_campaign", new_callable=AsyncMock) as mock_pause,
        patch("redteam_forge.workers.pipeline.skip_pending_attacks", new_callable=AsyncMock) as mock_skip,
        patch("redteam_forge.workers.pipeline.update_campaign_spend", new_callable=AsyncMock),
    ):
        await process_judge(row, mock_judge, mock_pool)

        # Circuit breaker should NOT be checked on errors
        mock_health.assert_not_awaited()
        mock_pause.assert_not_awaited()
        mock_skip.assert_not_awaited()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run python -m pytest tests/test_pipeline_circuit_breaker.py -v`
Expected: ImportError — `check_campaign_health` not imported in pipeline.py

- [ ] **Step 3: Modify pipeline.py to integrate the circuit breaker**

Add these imports to the top of `src/redteam_forge/workers/pipeline.py` (after the existing imports):

```python
from redteam_forge.workers.circuit_breaker import check_campaign_health
from redteam_forge.db.connection import (
    # ... existing imports ...
    pause_campaign,
    skip_pending_attacks,
    update_campaign_spend,
)
```

Then modify `process_judge` — add the circuit breaker check after the verdict is saved successfully. Insert after the `logger.info("Judge verdict for %s: ...")` line (line 130) and before the `except Exception:` block (line 131). The new code goes inside the `try` block:

```python
        # --- Circuit breaker check ---
        # Calculate cumulative spend and update DB
        total_usd = 0.0
        for agent_usage in usage.values():
            if isinstance(agent_usage, dict):
                total_usd += float(agent_usage.get("usd", 0.0) if isinstance(agent_usage, dict) else 0.0)
        await update_campaign_spend(pool, campaign_id, total_usd)

        # Check campaign health
        health = await check_campaign_health(pool, campaign_id)
        if not health.ok:
            logger.warning("Circuit breaker tripped for %s: %s", campaign_id, health.reason)
            await pause_campaign(pool, campaign_id, health.reason)
            skipped = await skip_pending_attacks(pool, campaign_id)
            await insert_pipeline_event(
                pool, campaign_id, "circuit_breaker", "trip",
                detail={
                    "reason": health.reason,
                    "total_spent": health.total_spent,
                    "signal_count": health.signal_count,
                    "consecutive_pass": health.consecutive_pass,
                    "skipped_attacks": skipped,
                },
            )
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run python -m pytest tests/test_pipeline_circuit_breaker.py -v`
Expected: All 3 tests pass

- [ ] **Step 5: Run all tests to check for regressions**

Run: `uv run python -m pytest tests/ -x -q`
Expected: All tests pass

- [ ] **Step 6: Commit**

```bash
git add src/redteam_forge/workers/pipeline.py tests/test_pipeline_circuit_breaker.py
git commit -m "feat: integrate circuit breaker into pipeline worker post-judge"
```

---

### Task 6: Campaign Resume Endpoint and Launch Config

**Files:**
- Modify: `src/redteam_forge/api.py` (add resume endpoint, extend CampaignRequest, emit paused in stream)
- Create: `tests/test_campaign_resume.py`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_campaign_resume.py`:

```python
"""Tests for the campaign resume endpoint."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest


async def test_resume_resets_skipped_attacks():
    from redteam_forge.db.connection import resume_campaign

    mock_conn = AsyncMock()
    # First execute: update campaign_runs status
    # Second execute: reset skipped to pending_attack
    mock_conn.execute = AsyncMock(side_effect=["UPDATE 1", "UPDATE 4"])
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    count = await resume_campaign(mock_pool, "campaign-1")

    assert count == 4
    # Verify both queries ran
    assert mock_conn.execute.await_count == 2
    # Second query should reset skipped → pending_attack
    second_sql = mock_conn.execute.call_args_list[1][0][0]
    assert "pending_attack" in second_sql
    assert "skipped" in second_sql


async def test_resume_sets_status_running():
    from redteam_forge.db.connection import resume_campaign

    mock_conn = AsyncMock()
    mock_conn.execute = AsyncMock(side_effect=["UPDATE 1", "UPDATE 0"])
    mock_pool = MagicMock()
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)

    await resume_campaign(mock_pool, "campaign-1")

    first_sql = mock_conn.execute.call_args_list[0][0][0]
    assert "running" in first_sql.lower()
```

- [ ] **Step 2: Run tests to verify they pass**

The `resume_campaign` function was already added in Task 3 step 3.

Run: `uv run python -m pytest tests/test_campaign_resume.py -v`
Expected: Both tests pass

- [ ] **Step 3: Extend CampaignRequest with budget and circuit breaker config**

In `src/redteam_forge/api.py`, modify the `CampaignRequest` model (around line 1195):

```python
class CampaignRequest(BaseModel):
    categories: list[str] = ["LLM01", "LLM06", "LLM09"]
    max_turns: int = 5
    campaign_name: str = ""
    max_attacks: int = 9
    priority_weights: dict[str, float] | None = None
    budget_limit_usd: float | None = None
    circuit_breaker: dict | None = None  # keys: max_consecutive_pass, min_signal_ratio
```

- [ ] **Step 4: Pass budget/config to create_campaign_run**

Modify `create_campaign_run` in `src/redteam_forge/db/connection.py` to accept budget and config:

```python
async def create_campaign_run(
    pool: asyncpg.Pool,
    campaign_id: str,
    name: str,
    categories: list[str],
    total_attacks: int,
    budget_limit_usd: float | None = None,
    config: dict | None = None,
) -> None:
    """Insert a new campaign run record."""
    async with pool.acquire() as conn:
        await conn.execute(
            """
            INSERT INTO campaign_runs (id, name, categories, total_attacks, budget_limit_usd, config)
            VALUES ($1, $2, $3, $4, $5, $6::jsonb)
            """,
            campaign_id,
            name,
            ",".join(categories),
            total_attacks,
            budget_limit_usd,
            json.dumps(config or {}),
        )
```

Then update the call in `api.py` `run_campaign` stream function (around line 1240):

```python
                await create_campaign_run(
                    _db_pool, campaign_id, campaign_name, req.categories, total,
                    budget_limit_usd=req.budget_limit_usd,
                    config=req.circuit_breaker or {},
                )
```

- [ ] **Step 5: Add the resume API endpoint**

Add this endpoint to `src/redteam_forge/api.py` (after the `run_campaign` endpoint, before the CI/CD section):

```python
@app.post("/api/campaign/{campaign_id}/resume")
async def resume_campaign_endpoint(
    _session: DashboardAuth, campaign_id: str
) -> dict:
    """Resume a paused campaign — re-queues skipped attacks."""
    if not _db_pool:
        raise HTTPException(status_code=503, detail="Database not available")
    from redteam_forge.db.connection import resume_campaign as db_resume
    requeued = await db_resume(_db_pool, campaign_id)
    await insert_pipeline_event(
        _db_pool, campaign_id, "circuit_breaker", "resume",
        detail={"requeued_attacks": requeued},
    )
    return {"resumed": True, "requeued_attacks": requeued}
```

- [ ] **Step 6: Emit paused event in campaign stream**

In the campaign stream polling loop in `api.py`, add a check for paused status. Find the section after the `completed` counter logic (around line 1292, after `elapsed_s = ...`) and add before the `if completed >= total:` check:

```python
            # Check if campaign was paused by circuit breaker
            if _db_pool:
                try:
                    cr = await _db_pool.fetchrow(
                        "SELECT status, summary FROM campaign_runs WHERE id = $1",
                        campaign_id,
                    )
                    if cr and cr["status"] == "paused":
                        summary = json.loads(cr["summary"]) if isinstance(cr["summary"], str) else (cr["summary"] or {})
                        yield json.dumps({
                            "paused": True,
                            "reason": summary.get("pause_reason", "Circuit breaker tripped"),
                            "completed": len(last_status),
                            "total": total,
                            "campaign_name": campaign_name,
                        }) + "\n"
                        break
                except Exception:
                    pass
```

- [ ] **Step 7: Run all tests**

Run: `uv run python -m pytest tests/ -x -q`
Expected: All tests pass

- [ ] **Step 8: Commit**

```bash
git add src/redteam_forge/api.py src/redteam_forge/db/connection.py tests/test_campaign_resume.py
git commit -m "feat: add resume endpoint, budget config in campaign launch, paused stream event"
```

---

### Task 7: Dashboard UI for Paused State

**Files:**
- Modify: `src/redteam_forge/static/dashboard.html` (handle paused event in campaign stream, show resume button)

- [ ] **Step 1: Add paused state handling to the campaign stream handler**

Find the campaign stream event handler in `dashboard.html` — the section that processes SSE events from `/api/campaign/run`. Look for where `data.done` is handled. Add handling for `data.paused` right before it:

```javascript
          // Campaign paused by circuit breaker
          if (data.paused) {
            campaignHeader.innerHTML = `
              <span style="color:var(--high);font-weight:600">
                ⚠ Paused: ${esc(data.reason)}
              </span>
              <span style="font-size:12px;color:var(--text-muted);margin-left:12px">
                ${data.completed}/${data.total} completed
              </span>
              <button onclick="resumeCampaign('${esc(data.campaign_name)}')"
                      style="margin-left:16px;padding:6px 14px;border-radius:7px;border:none;
                             background:var(--primary);color:#fff;font-size:12px;font-weight:600;
                             cursor:pointer">
                ▶ Resume Campaign
              </button>`;
            return;
          }
```

- [ ] **Step 2: Add the resumeCampaign function**

Add this function near the other campaign-related functions:

```javascript
  async function resumeCampaign(campaignId) {
    try {
      const res = await apiFetch(`/api/campaign/${encodeURIComponent(campaignId)}/resume`, {
        method: 'POST',
      });
      if (res.resumed) {
        showToast(`Campaign resumed — ${res.requeued_attacks} attacks re-queued`);
        // Re-trigger the campaign to resume streaming
        location.reload();
      }
    } catch (e) {
      showToast('Failed to resume campaign: ' + e.message, 'error');
    }
  }
```

- [ ] **Step 3: Add the skipped status to the terminal statuses set**

In `api.py`, update the `_TERMINAL` set in the campaign stream to also include `'skipped'`:

```python
            _TERMINAL = {"judged", "complete", "pending_review", "error_attack", "error_judge", "error_doc", "skipped"}
```

- [ ] **Step 4: Verify visually by reviewing the code**

Read the modified sections to verify the paused event handling integrates cleanly.

- [ ] **Step 5: Commit**

```bash
git add src/redteam_forge/static/dashboard.html src/redteam_forge/api.py
git commit -m "feat: dashboard paused state with reason display and resume button"
```

---

### Task 8: Final Integration Test and Cleanup

**Files:**
- All modified files

- [ ] **Step 1: Run the full test suite**

Run: `uv run python -m pytest tests/ -v`
Expected: All tests pass, including:
- `tests/test_circuit_breaker.py` (9 tests)
- `tests/test_circuit_breaker_db.py` (4 tests)
- `tests/test_pipeline_circuit_breaker.py` (3 tests)
- `tests/test_campaign_resume.py` (2 tests)
- All existing tests still pass

- [ ] **Step 2: Verify the circuit breaker module imports cleanly**

Run: `uv run python -c "from redteam_forge.workers.circuit_breaker import check_campaign_health, evaluate_health, CampaignHealth; print('OK')"`
Expected: `OK`

- [ ] **Step 3: Verify the DB helpers import cleanly**

Run: `uv run python -c "from redteam_forge.db.connection import pause_campaign, skip_pending_attacks, update_campaign_spend, load_campaign_health_data, resume_campaign; print('OK')"`
Expected: `OK`

- [ ] **Step 4: Commit any final cleanup**

```bash
git add -A
git commit -m "chore: circuit breaker final cleanup"
```

- [ ] **Step 5: Deploy to Railway**

```bash
railway up
```
