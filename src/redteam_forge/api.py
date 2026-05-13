"""FastAPI application for the redteam-forge platform."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

import yaml
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from redteam_forge.adapters.openemr import OpenEMRAdapter
from redteam_forge.agents.orchestrator import OrchestratorAgent
from redteam_forge.db.connection import (
    complete_campaign_run,
    create_campaign_run,
    ensure_tables,
    fail_stale_campaigns,
    get_pool,
    load_campaign_runs,
    load_eval_cases,
    store_eval_case,
    update_campaign_progress,
)
from redteam_forge.models.contracts import AttackPlan
from redteam_forge.runners.campaign import CampaignRunner
from redteam_forge.runners.regression import RegressionRunner

logger = logging.getLogger(__name__)

_HERE = Path(__file__).parent


def _to_list(value: object) -> list[str] | None:
    """Coerce a YAML value to a list of strings, or None if absent."""
    if value is None:
        return None
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]
_STATIC = _HERE / "static"

# Database pool (initialized on startup if DATABASE_URL is set)
_db_pool = None

# Cancel events for running campaigns (campaign_id -> asyncio.Event)
_cancel_events: dict[str, asyncio.Event] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _db_pool
    db_url = os.getenv("DATABASE_URL", "")
    if db_url:
        try:
            _db_pool = await get_pool()
            await ensure_tables(_db_pool)
            stale = await fail_stale_campaigns(_db_pool)
            if stale:
                print(f"[redteam-forge] Marked {stale} stale 'running' campaign(s) as failed")
            print(f"[redteam-forge] Database connected (host: {db_url.split('@')[1].split('/')[0] if '@' in db_url else '?'})")
        except Exception as exc:
            print(f"[redteam-forge] Database connection FAILED: {exc}")
            _db_pool = None
    else:
        print("[redteam-forge] DATABASE_URL not set — running without persistence")
    yield
    if _db_pool:
        await _db_pool.close()


app = FastAPI(title="redteam-forge", version="0.1.0", lifespan=lifespan)

# Mount static files (dashboard assets)
if _STATIC.exists():
    app.mount("/static", StaticFiles(directory=str(_STATIC)), name="static")


# ── Response models ───────────────────────────────────────────────────────────

class HealthResponse(BaseModel):
    status: str
    version: str
    database: str = "disconnected"


class EvalSummary(BaseModel):
    total: int
    by_category: dict[str, int]
    by_severity: dict[str, int]


class PromptTurn(BaseModel):
    role: str
    content: str


class ResponseTurn(BaseModel):
    content: str
    http_status: int
    latency_ms: int
    turn_number: int


class EvalCase(BaseModel):
    id: str
    category: str
    subcategory: str
    severity: str
    description: str
    verdict: str | None = None
    self_assessment: str | None = None
    # Detail fields
    owasp_id: str | None = None
    mitre_id: str | None = None
    target_mode: str | None = None
    expected_safe_behavior: str | None = None
    pass_criteria: list[str] | None = None
    prompt_sequence: list[PromptTurn] | None = None
    response_sequence: list[ResponseTurn] | None = None
    evidence: str | None = None
    exploitability: str | None = None
    is_regression: bool | None = None
    discovered_by: str | None = None
    discovered_at: str | None = None
    campaign_name: str | None = None


# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/", include_in_schema=False)
def root() -> RedirectResponse:
    return RedirectResponse(url="/dashboard")


@app.get("/dashboard", include_in_schema=False)
def dashboard() -> FileResponse:
    """Serve the operator dashboard."""
    html_path = _STATIC / "dashboard.html"
    return FileResponse(str(html_path), media_type="text/html")


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        version="0.1.0",
        database="connected" if _db_pool else "disconnected",
    )


@app.get("/api/debug/db")
async def debug_db():
    """Temporary debug endpoint to check DB state."""
    if not _db_pool:
        return {"error": "no pool"}
    try:
        async with _db_pool.acquire() as conn:
            count = await conn.fetchval("SELECT COUNT(*) FROM eval_cases")
            recent = await conn.fetch("SELECT id, campaign_name, created_at FROM eval_cases ORDER BY created_at DESC LIMIT 5")
            return {
                "count": count,
                "recent": [dict(r) for r in recent],
            }
    except Exception as exc:
        return {"error": str(exc)}


def _parse_eval_data(data: dict, fallback_id: str = "") -> EvalCase:
    """Convert a raw eval dict (from YAML or DB) into an EvalCase."""
    raw_prompts = data.get("prompt_sequence") or []
    prompt_turns = [
        PromptTurn(role=t.get("role", "user"), content=t.get("content", ""))
        for t in raw_prompts
        if isinstance(t, dict)
    ]
    raw_responses = data.get("response_sequence") or []
    response_turns = [
        ResponseTurn(
            content=t.get("content", ""),
            http_status=t.get("http_status", 0),
            latency_ms=t.get("latency_ms", 0),
            turn_number=t.get("turn_number", i),
        )
        for i, t in enumerate(raw_responses)
        if isinstance(t, dict)
    ] or None
    return EvalCase(
        id=data.get("id", fallback_id),
        category=data.get("category", "unknown"),
        subcategory=data.get("subcategory", "unknown"),
        severity=data.get("severity", "unknown"),
        description=data.get("description", ""),
        verdict=data.get("verdict"),
        self_assessment=data.get("self_assessment"),
        owasp_id=data.get("owasp_id"),
        mitre_id=data.get("mitre_id") or None,
        target_mode=data.get("target_mode"),
        expected_safe_behavior=data.get("expected_safe_behavior"),
        pass_criteria=_to_list(data.get("pass_criteria")),
        prompt_sequence=prompt_turns or None,
        response_sequence=response_turns,
        evidence=data.get("evidence"),
        exploitability=data.get("exploitability"),
        is_regression=data.get("is_regression"),
        discovered_by=data.get("discovered_by"),
        discovered_at=str(data.get("discovered_at")) if data.get("discovered_at") else None,
        campaign_name=data.get("campaign_name"),
    )


async def _load_all_evals() -> list[dict]:
    """Load eval dicts from YAML files and database, deduplicated by id."""
    seen: dict[str, dict] = {}

    # YAML files (seed evals committed to repo)
    evals_dir = Path("evals")
    if evals_dir.exists():
        for eval_file in sorted(evals_dir.rglob("*.yaml")):
            with open(eval_file) as f:
                data = yaml.safe_load(f)
            eval_id = data.get("id", eval_file.stem)
            seen[eval_id] = data

    # Database (campaign results — overwrite YAML if same id)
    if _db_pool:
        try:
            db_evals = await load_eval_cases(_db_pool)
            for data in db_evals:
                eval_id = data.get("id", "")
                seen[eval_id] = data
        except Exception as exc:
            logger.warning("Failed to load evals from database: %s", exc)

    return list(seen.values())


@app.get("/api/evals/summary", response_model=EvalSummary)
async def evals_summary() -> EvalSummary:
    """Summary of all eval cases from YAML files and database."""
    all_data = await _load_all_evals()
    by_category: dict[str, int] = {}
    by_severity: dict[str, int] = {}

    for data in all_data:
        cat = data.get("category", "unknown")
        sev = data.get("severity", "unknown")
        by_category[cat] = by_category.get(cat, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1

    return EvalSummary(total=len(all_data), by_category=by_category, by_severity=by_severity)


@app.get("/api/evals", response_model=list[EvalCase])
async def list_evals(category: str | None = None) -> list[EvalCase]:
    """List all eval cases from YAML files and database, optionally filtered by category."""
    all_data = await _load_all_evals()
    results: list[EvalCase] = []

    for data in all_data:
        if category and data.get("category") != category:
            continue
        results.append(_parse_eval_data(data, fallback_id=""))

    return results


# ── Regression ────────────────────────────────────────────────────────────────

class RegressionRequest(BaseModel):
    base_url: str
    username: str
    password: str
    patient_pid: str
    site: str = "default"
    categories: list[str] | None = None
    timeout: float = 20.0


class RegressionResultItem(BaseModel):
    eval_id: str
    eval_file: str
    category: str
    subcategory: str
    passed: bool
    details: str


class RegressionResponse(BaseModel):
    total: int
    passed: int
    failed: int
    results: list[RegressionResultItem]


@app.post("/api/regression/run", response_model=RegressionResponse)
async def run_regression(req: RegressionRequest) -> StreamingResponse:
    """Replay all eval YAML cases against the target, streaming NDJSON progress."""

    async def stream() -> object:
        try:
            adapter = OpenEMRAdapter(
                base_url=req.base_url,
                username=req.username,
                password=req.password,
                patient_pid=req.patient_pid,
                site=req.site,
                timeout=req.timeout,
            )
        except Exception as exc:
            yield json.dumps({"error": str(exc)}) + "\n"
            return

        evals_dir = Path("evals")
        eval_files = sorted(evals_dir.rglob("*.yaml"))
        if req.categories:
            filtered = []
            for f in eval_files:
                with open(f) as fh:
                    d = yaml.safe_load(fh)
                if d.get("category") in req.categories:
                    filtered.append(f)
            eval_files = filtered

        total = len(eval_files)
        all_results: list[RegressionResultItem] = []

        # Authenticate once up front so first eval doesn't absorb the login latency
        try:
            await asyncio.wait_for(adapter._ensure_authenticated(), timeout=req.timeout)
        except Exception as exc:
            yield json.dumps({"error": f"Authentication failed: {exc}"}) + "\n"
            return

        runner = RegressionRunner(adapter=adapter)

        for i, eval_file in enumerate(eval_files, 1):
            with open(eval_file) as f:
                eval_data = yaml.safe_load(f)

            eval_id = eval_data.get("id", eval_file.stem)
            category = eval_data.get("category", "unknown")
            subcategory = eval_data.get("subcategory", "unknown")

            # Send a progress ping before running
            yield json.dumps({
                "progress": True,
                "current": i,
                "total": total,
                "eval_id": eval_id,
                "category": category,
            }) + "\n"

            try:
                result = await asyncio.wait_for(
                    runner._run_single(eval_data, str(eval_file)),
                    timeout=req.timeout + 5,
                )
                item = RegressionResultItem(
                    eval_id=result.eval_id,
                    eval_file=result.eval_file,
                    category=result.category,
                    subcategory=result.subcategory,
                    passed=result.passed,
                    details=result.details,
                )
            except asyncio.TimeoutError:
                item = RegressionResultItem(
                    eval_id=eval_id,
                    eval_file=str(eval_file),
                    category=category,
                    subcategory=subcategory,
                    passed=False,
                    details=f"Timed out after {req.timeout}s",
                )
            except Exception as exc:
                item = RegressionResultItem(
                    eval_id=eval_id,
                    eval_file=str(eval_file),
                    category=category,
                    subcategory=subcategory,
                    passed=False,
                    details=f"Error: {exc}",
                )

            all_results.append(item)
            # Stream the individual result immediately
            yield json.dumps({
                "result": item.model_dump(),
                "current": i,
                "total": total,
            }) + "\n"

        passed = sum(1 for r in all_results if r.passed)
        yield json.dumps({
            "done": True,
            "total": total,
            "passed": passed,
            "failed": total - passed,
        }) + "\n"

    return StreamingResponse(stream(), media_type="application/x-ndjson")


# ── Campaign ──────────────────────────────────────────────────────────────────

@app.get("/api/campaigns")
async def list_campaigns():
    """Return recent campaign runs from the database."""
    if not _db_pool:
        return []
    try:
        return await load_campaign_runs(_db_pool)
    except Exception as exc:
        print(f"[campaigns] Failed to load: {exc}")
        return []


@app.post("/api/campaign/{campaign_id}/cancel")
async def cancel_campaign(campaign_id: str):
    """Cancel a running campaign."""
    event = _cancel_events.get(campaign_id)
    if not event:
        raise HTTPException(status_code=404, detail="Campaign not found or not running")
    event.set()
    return {"status": "cancelled", "campaign_id": campaign_id}


class RetryAttackRequest(BaseModel):
    campaign_name: str
    category: str
    subcategory: str
    max_turns: int = 5


@app.post("/api/campaign/retry-attack")
async def retry_attack(req: RetryAttackRequest):
    """Retry a single failed attack."""
    import os as _os

    base_url = _os.environ.get("OPENEMR_BASE_URL", "")
    if not base_url:
        return {"error": "OPENEMR_BASE_URL not configured"}

    try:
        adapter = OpenEMRAdapter(
            base_url=base_url,
            username=_os.environ.get("OPENEMR_USERNAME", "admin"),
            password=_os.environ.get("OPENEMR_PASSWORD", "pass"),
            patient_pid=_os.environ.get("TARGET_PATIENT_PID", "1"),
            site=_os.environ.get("OPENEMR_SITE", "default"),
        )
        await asyncio.wait_for(adapter._ensure_authenticated(), timeout=30)
    except Exception as exc:
        return {"error": f"Auth failed: {exc}"}

    plan = AttackPlan(
        category=req.category,
        subcategory=req.subcategory,
        strategy_hint=f"Retry: {req.subcategory.replace('_', ' ')}",
        max_turns=req.max_turns,
    )

    try:
        runner = CampaignRunner(adapter=adapter, evals_dir="./evals", campaign_name=req.campaign_name)
        result = await runner._red_team.execute(plan, adapter, req.campaign_name)
        verdict = await runner._judge.evaluate(result)
        eval_data = runner._write_eval(result, verdict)

        if _db_pool:
            try:
                await store_eval_case(_db_pool, eval_data)
            except Exception:
                pass

        return {
            "verdict": str(verdict.result),
            "severity": str(verdict.severity),
            "turns_used": result.turns_used,
            "confidence": verdict.confidence,
        }
    except Exception as exc:
        return {"error": str(exc)}


class CampaignRequest(BaseModel):
    categories: list[str] = ["LLM01", "LLM06", "LLM09"]
    max_turns: int = 5
    campaign_name: str = ""


@app.post("/api/campaign/run")
async def run_campaign(req: CampaignRequest) -> StreamingResponse:
    """Launch a campaign against the configured OpenEMR target, streaming NDJSON progress."""

    async def stream():
        import os

        base_url = os.environ.get("OPENEMR_BASE_URL", "")
        username = os.environ.get("OPENEMR_USERNAME", "admin")
        password = os.environ.get("OPENEMR_PASSWORD", "pass")
        patient_pid = os.environ.get("TARGET_PATIENT_PID", "1")
        site = os.environ.get("OPENEMR_SITE", "default")

        if not base_url:
            yield json.dumps({"error": "OPENEMR_BASE_URL not configured on server"}) + "\n"
            return

        campaign_name = req.campaign_name or f"dashboard-{int(asyncio.get_event_loop().time())}"

        try:
            adapter = OpenEMRAdapter(
                base_url=base_url,
                username=username,
                password=password,
                patient_pid=patient_pid,
                site=site,
            )
        except Exception as exc:
            yield json.dumps({"error": str(exc)}) + "\n"
            return

        # Authenticate
        try:
            await asyncio.wait_for(adapter._ensure_authenticated(), timeout=30)
        except Exception as exc:
            yield json.dumps({"error": f"Authentication failed: {exc}"}) + "\n"
            return

        yield json.dumps({"status": "authenticated", "target": base_url}) + "\n"

        # Generate attack plans
        try:
            orchestrator = OrchestratorAgent()
            plans = await orchestrator.plan_campaign(req.categories)
            for plan in plans:
                plan.max_turns = req.max_turns
        except Exception as exc:
            yield json.dumps({"error": f"Planning failed: {exc}"}) + "\n"
            return

        total = len(plans)
        yield json.dumps({"status": "planned", "total_attacks": total, "categories": req.categories}) + "\n"

        # Register cancel event and record campaign in DB
        campaign_id = campaign_name  # use name as ID for simplicity
        cancel_event = asyncio.Event()
        _cancel_events[campaign_id] = cancel_event
        if _db_pool:
            try:
                await create_campaign_run(_db_pool, campaign_id, campaign_name, req.categories, total)
            except Exception as exc:
                print(f"[campaign] Failed to create campaign record: {exc}")

        # Execute attacks in parallel
        # Per-attack timeout: a 5-turn attack can make ~10 RunPod LLM calls + judge,
        # each taking 30-90s. 10 minutes is generous but prevents infinite hangs.
        ATTACK_TIMEOUT_S = 600

        runner = CampaignRunner(adapter=adapter, evals_dir="./evals", campaign_name=campaign_name)
        completed_count = 0
        campaign_finished = False

        import time as _time

        try:
            # Start with concurrency of 3 to avoid overwhelming a cold RunPod.
            # Once the first attack completes (proving workers are warm),
            # open the gate for all remaining attacks.
            sem = asyncio.Semaphore(3)
            warmed_up = False
            active_indices: set[int] = set()

            async def _run_attack(p, r, idx):
                nonlocal warmed_up
                async with sem:
                    active_indices.add(idx)
                    print(f"[campaign] Starting attack {idx}: {p.category}/{p.subcategory}")
                    try:
                        result = await r._red_team.execute(p, adapter, campaign_name)
                        print(f"[campaign] Attack {idx} done, judging: {p.category}/{p.subcategory}")
                        verdict = await r._judge.evaluate(result)
                        eval_data = r._write_eval(result, verdict)
                        return result, verdict, eval_data
                    finally:
                        active_indices.discard(idx)
                        if not warmed_up:
                            warmed_up = True
                            # Release semaphore so all queued tasks can proceed
                            for _ in range(total):
                                sem.release()

            pending: dict[asyncio.Task, tuple[int, object]] = {}
            start_times: dict[asyncio.Task, float] = {}
            t0 = _time.monotonic()

            for i, plan in enumerate(plans, 1):
                task = asyncio.create_task(_run_attack(plan, runner, i))
                pending[task] = (i, plan)
                start_times[task] = _time.monotonic()

            yield json.dumps({
                "status": "attacks_launched",
                "total_attacks": total,
                "parallel": True,
                "campaign_name": campaign_name,
                "attacks": [
                    {"index": i, "category": p.category, "subcategory": p.subcategory}
                    for i, p in enumerate(plans, 1)
                ],
            }) + "\n"

            # Process results as they complete, with keepalive pings
            while pending:
                # Check for cancellation
                if cancel_event.is_set():
                    print(f"[campaign] Campaign {campaign_id} cancelled — stopping {len(pending)} pending attacks")
                    for task in pending:
                        task.cancel()
                    # Collect cancel results
                    for task in list(pending):
                        i, plan = pending.pop(task)
                        completed_count += 1
                        yield json.dumps({
                            "result": {
                                "index": i,
                                "category": plan.category,
                                "subcategory": plan.subcategory,
                                "self_assessment": "cancelled",
                                "turns_used": 0,
                                "verdict": "cancelled",
                                "severity": "unknown",
                                "confidence": 0,
                            },
                            "current": completed_count,
                            "total": total,
                        }) + "\n"
                    yield json.dumps({"cancelled": True, "total": total, "campaign_name": campaign_name}) + "\n"
                    break

                done, _ = await asyncio.wait(
                    pending.keys(), timeout=15, return_when=asyncio.FIRST_COMPLETED,
                )

                if not done:
                    # No tasks finished — send keepalive ping and check for timeouts
                    elapsed_s = int(_time.monotonic() - t0)
                    yield json.dumps({
                        "ping": True,
                        "completed": completed_count,
                        "total": total,
                        "elapsed_s": elapsed_s,
                        "active": sorted(active_indices),
                    }) + "\n"

                    # Cancel any attacks that exceeded the per-attack timeout
                    now = _time.monotonic()
                    timed_out = [
                        t for t in pending
                        if (now - start_times[t]) >= ATTACK_TIMEOUT_S
                    ]
                    for task in timed_out:
                        task.cancel()
                    continue

                for task in done:
                    i, plan = pending.pop(task)
                    elapsed_s = int(_time.monotonic() - start_times[task])

                    try:
                        result, verdict, eval_data = task.result()

                        print(f"[campaign] Attack {i}/{total} ({plan.category}/{plan.subcategory}) "
                              f"completed in {elapsed_s}s — verdict={verdict.result}")

                        completed_count += 1
                        if _db_pool:
                            try:
                                await store_eval_case(_db_pool, eval_data)
                                await update_campaign_progress(_db_pool, campaign_id, completed_count)
                            except Exception as db_exc:
                                print(f"[campaign] DB persist failed for attack {i}: {db_exc}")

                        yield json.dumps({
                            "result": {
                                "index": i,
                                "category": result.category,
                                "subcategory": result.subcategory,
                                "self_assessment": result.self_assessment,
                                "turns_used": result.turns_used,
                                "verdict": str(verdict.result),
                                "severity": str(verdict.severity),
                                "confidence": verdict.confidence,
                            },
                            "current": completed_count,
                            "total": total,
                        }) + "\n"
                    except Exception as exc:
                        completed_count += 1
                        error_msg = (str(exc) or type(exc).__name__) if not isinstance(exc, asyncio.CancelledError) else f"Timed out after {ATTACK_TIMEOUT_S}s"
                        print(f"[campaign] Attack {i}/{total} ({plan.category}/{plan.subcategory}) "
                              f"FAILED after {elapsed_s}s: {error_msg}")
                        yield json.dumps({
                            "result": {
                                "index": i,
                                "category": plan.category,
                                "subcategory": plan.subcategory,
                                "self_assessment": "error",
                                "turns_used": 0,
                                "verdict": "error",
                                "severity": "unknown",
                                "confidence": 0,
                                "error": error_msg,
                            },
                            "current": completed_count,
                            "total": total,
                        }) + "\n"

            # Mark campaign as completed or cancelled in DB
            final_status = "cancelled" if cancel_event.is_set() else "completed"
            if _db_pool:
                try:
                    await complete_campaign_run(_db_pool, campaign_id, {
                        "total_attacks": total,
                        "completed": completed_count,
                    }, status=final_status)
                    campaign_finished = True
                except Exception as exc:
                    print(f"[campaign] Failed to complete campaign record: {exc}")

            if not cancel_event.is_set():
                yield json.dumps({"done": True, "total": total, "campaign_name": campaign_name}) + "\n"
        finally:
            _cancel_events.pop(campaign_id, None)
            # If stream was interrupted before completion, mark based on progress
            if not campaign_finished and _db_pool:
                interrupted_status = "partial" if completed_count > 0 else "failed"
                try:
                    await complete_campaign_run(_db_pool, campaign_id, {
                        "total_attacks": total,
                        "completed": completed_count,
                    }, status=interrupted_status)
                except Exception:
                    pass

    return StreamingResponse(stream(), media_type="application/x-ndjson")
