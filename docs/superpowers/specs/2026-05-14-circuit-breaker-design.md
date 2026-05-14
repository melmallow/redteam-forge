# Circuit Breaker: Cost-Aware Campaign Halting

## Problem

Token usage is tracked per-eval in `_usage` dicts, but the pipeline has no cost-awareness, no circuit breaker, and no ability to halt or redirect spend. A campaign of 9+ attacks can burn through budget producing only PASS verdicts (target defended successfully) with no actionable findings.

## Design

### Signal Definition

- **Signal** = a FAIL or PARTIAL verdict (confirmed exploit or exploitable pattern)
- **No signal** = PASS verdict (target refused/deflected)
- Cost accumulating without signal means spending money on attacks that confirm the target is secure, without finding vulnerabilities

### Circuit Breaker Module

New file: `src/redteam_forge/workers/circuit_breaker.py`

Single public function:

```python
async def check_campaign_health(pool, campaign_id) -> CampaignHealth
```

Queries the DB for:
1. Campaign's `budget_limit_usd`, plus config JSONB for `max_consecutive_pass` and `min_signal_ratio`
2. All eval cases for that campaign with their `_usage` costs and verdict results
3. Computes: `total_spent`, `signal_count` (FAIL+PARTIAL), `consecutive_pass_tail` (streak at end of completed evals)

Returns:

```python
@dataclass
class CampaignHealth:
    ok: bool
    reason: str | None
    total_spent: float
    signal_count: int
    consecutive_pass: int
    signal_ratio: float  # signals per dollar, 0 if nothing spent
```

#### Trip Conditions (any one triggers)

| Condition | Default | Reason template |
|-----------|---------|-----------------|
| `total_spent >= budget_limit_usd` | None (uncapped) | "Budget limit of $X.XX reached ($Y.YY spent)" |
| `consecutive_pass >= max_consecutive_pass` | 5 | "N consecutive tests passed without finding vulnerabilities -- cost accumulating without signal" |
| `signal_ratio < min_signal_ratio` AND `total_spent > 1.0` | 0 (disabled) | "Signal-to-cost ratio (X.XX findings/$) dropped below minimum threshold (Y.YY)" |

The $1.00 spend floor on signal ratio prevents tripping on the first PASS of a new campaign.

### Pipeline Worker Integration

Location: `src/redteam_forge/workers/pipeline.py`

After `process_judge` completes, before claiming the next `pending_attack`, the worker calls `check_campaign_health()`.

**When tripped (`ok=False`):**
1. Update `campaigns.status` to `'paused'`
2. Store the reason in `campaigns.summary` JSONB (key: `"pause_reason"`)
3. Insert a pipeline event: `agent="circuit_breaker"`, `action="trip"`, with reason in detail
4. Mark all remaining `pending_attack` rows for that campaign as `skipped`
5. In-flight attacks/judges finish normally -- only new claims are stopped

**Budget tracking:** After each judge verdict, update `campaigns.budget_spent_usd` with cumulative spend from `_usage`. This activates the currently-unused DB column.

#### New DB Helpers (in `db/connection.py`)

- `pause_campaign(pool, campaign_id, reason)` -- sets status to paused, writes pause_reason to summary
- `skip_pending_attacks(pool, campaign_id)` -- bulk updates pending_attack rows to skipped
- `update_campaign_spend(pool, campaign_id, spent_usd)` -- updates budget_spent_usd
- `load_campaign_health_data(pool, campaign_id)` -- returns budget config + eval verdicts/costs for circuit breaker computation

### Campaign Resume

New endpoint: `POST /api/campaign/{id}/resume`

- Sets `campaigns.status` back to `'running'`
- Resets `skipped` attacks back to `pending_attack`
- Inserts a pipeline event: `agent="circuit_breaker"`, `action="resume"`
- Worker picks up pending attacks on next poll cycle

### Dashboard Visibility

When the circuit breaker trips during a running campaign stream:
- The SSE stream emits `{"paused": true, "reason": "...", "spent": "$X.XX", "signals": N}`
- The campaign header shows the pause reason (where it currently shows progress like "Judging... 6/9 verdicts")
- A "Resume Campaign" button appears that calls the resume endpoint

### Campaign Launch Config

`CampaignRequest` model gains two optional fields:

```python
budget_limit_usd: float | None = None
circuit_breaker: dict | None = None  # keys: max_consecutive_pass, min_signal_ratio
```

Written to `campaigns.budget_limit_usd` and `campaigns.config` JSONB on launch.

## Test Plan

### Unit Tests: `tests/test_circuit_breaker.py`

Tests for `check_campaign_health` with mock DB data:

- `test_healthy_campaign` -- 2 FAIL + 1 PASS, under budget -> ok=True
- `test_budget_exceeded` -- spend hits limit -> ok=False, reason mentions budget
- `test_consecutive_pass_trips` -- 5 PASS in a row -> ok=False, reason mentions streak
- `test_signal_ratio_trips` -- $3 spent, 0 signals -> ok=False, reason mentions ratio
- `test_signal_ratio_ignores_low_spend` -- $0.50 spent, 0 signals -> ok=True (floor not met)
- `test_no_budget_set` -- null budget_limit -> budget check skipped

### Integration Tests: `tests/test_pipeline_circuit_breaker.py`

Tests for pipeline worker behavior:

- `test_worker_pauses_campaign_on_trip` -- mock breaker returns ok=False, verify: campaign paused, pending attacks skipped, pipeline event inserted
- `test_worker_continues_on_healthy` -- mock breaker returns ok=True, verify next attack claimed
- `test_inflight_attacks_complete_after_trip` -- attacks in attacking/judging status unaffected by pause

### Resume Tests: `tests/test_campaign_resume.py`

- `test_resume_resets_skipped_attacks` -- skipped -> pending_attack
- `test_resume_sets_status_running` -- campaign status back to running

## Files Changed

| File | Change |
|------|--------|
| `src/redteam_forge/workers/circuit_breaker.py` | New -- CampaignHealth dataclass + check_campaign_health() |
| `src/redteam_forge/workers/pipeline.py` | Add circuit breaker check after judge, budget tracking |
| `src/redteam_forge/db/connection.py` | Add pause_campaign, skip_pending_attacks, update_campaign_spend, load_campaign_health_data |
| `src/redteam_forge/api.py` | Add POST /api/campaign/{id}/resume, extend CampaignRequest, emit paused event in stream |
| `tests/test_circuit_breaker.py` | New -- unit tests |
| `tests/test_pipeline_circuit_breaker.py` | New -- integration tests |
| `tests/test_campaign_resume.py` | New -- resume tests |

## Out of Scope

- Orchestrator cost-awareness (deprioritizing low-signal categories) -- future enhancement
- Auto-redirect to high-signal plans on trip -- future enhancement, requires orchestrator integration
- Real-time cost dashboard updates -- existing auto-refresh covers this
