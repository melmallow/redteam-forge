"""FastAPI application for the redteam-forge platform."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

import yaml
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.middleware.sessions import SessionMiddleware

from redteam_forge.adapters.openemr import OpenEMRAdapter
from redteam_forge.agents.orchestrator import OrchestratorAgent
from redteam_forge.db.connection import (
    complete_campaign_run,
    create_campaign_run,
    ensure_tables,
    fail_stale_campaigns,
    get_pool,
    insert_pending_attack,
    insert_pipeline_event,
    load_campaign_runs,
    load_campaign_verdicts,
    load_eval_cases,
    load_eval_usage_snapshots,
    load_pipeline_events,
    load_review_queue,
    load_vulnerability_reports,
    recover_missing_attacks,
    reset_stale_claims,
    resume_campaign,
    store_attack_plans,
    store_eval_case,
    update_eval_status,
)
from redteam_forge.models.contracts import AttackPlan
from redteam_forge.runners.campaign import CampaignRunner
from redteam_forge.runners.regression import RegressionRunner
from redteam_forge.usage_cost import (
    ANTHROPIC_INPUT_PER_MTOK,
    ANTHROPIC_OUTPUT_PER_MTOK,
    RUNPOD_INPUT_PER_MTOK,
    RUNPOD_OUTPUT_PER_MTOK,
    merge_usage_spends,
)
from redteam_forge import auth
from redteam_forge.scheduler import get_scheduler
from redteam_forge.workers.pipeline import run_pipeline_worker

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
_shutdown_event: asyncio.Event | None = None
_worker_task: asyncio.Task | None = None

# Cancel events for running campaigns (campaign_id -> asyncio.Event)
_cancel_events: dict[str, asyncio.Event] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _db_pool, _shutdown_event, _worker_task
    auth.validate_auth_env()
    db_url = os.getenv("DATABASE_URL", "")
    if db_url:
        try:
            _db_pool = await get_pool()
            await ensure_tables(_db_pool)
            stale_campaigns = await fail_stale_campaigns(_db_pool)
            if stale_campaigns:
                print(f"[redteam-forge] Marked {stale_campaigns} stale campaign(s)")
            stale_claims = await reset_stale_claims(_db_pool)
            if stale_claims:
                print(f"[redteam-forge] Reset {stale_claims} stale claim(s)")
            # Recover missing attacks for partial campaigns
            for campaign in await load_campaign_runs(_db_pool):
                if campaign["status"] in ("partial", "running"):
                    recovered = await recover_missing_attacks(_db_pool, campaign["id"])
                    if recovered:
                        print(f"[redteam-forge] Recovered {recovered} missing attacks for {campaign['id']}")
            # Start background worker
            _shutdown_event = asyncio.Event()
            _worker_task = asyncio.create_task(run_pipeline_worker(_db_pool, _shutdown_event))
            print("[redteam-forge] Pipeline worker started")
            print("[redteam-forge] Database connected")
        except Exception as exc:
            print(f"[redteam-forge] Database connection FAILED: {exc}")
            _db_pool = None
    else:
        print("[redteam-forge] DATABASE_URL not set — running without persistence")

    # Prime CI/CD config cache from DB (or file fallback)
    global _cicd_config_cache
    _cicd_config_cache = await _load_cicd_config_from_db()

    # Start scheduler (works with or without DB)
    scheduler = get_scheduler()
    cicd_cfg = _load_cicd_config()
    scheduler.configure(cicd_cfg, pool=_db_pool)
    _shutdown_event = _shutdown_event or asyncio.Event()
    await scheduler.start(_shutdown_event)
    print("[redteam-forge] Scheduler started")

    yield

    if _shutdown_event:
        _shutdown_event.set()
    await scheduler.stop()
    if _worker_task:
        _worker_task.cancel()
        try:
            await _worker_task
        except asyncio.CancelledError:
            pass
    if _db_pool:
        await _db_pool.close()


_dashboard_auth = auth.auth_enabled()
app = FastAPI(
    title="redteam-forge",
    version="0.1.0",
    lifespan=lifespan,
    docs_url=None if _dashboard_auth else "/docs",
    redoc_url=None if _dashboard_auth else "/redoc",
    openapi_url=None if _dashboard_auth else "/openapi.json",
)

if _dashboard_auth:
    _cookie_secure = os.environ.get("DASHBOARD_COOKIE_SECURE", "").lower() in ("1", "true", "yes")
    app.add_middleware(
        SessionMiddleware,
        secret_key=auth.session_secret(),
        max_age=14 * 24 * 3600,
        same_site="lax",
        https_only=_cookie_secure,
    )

# Mount static files (dashboard assets)
if _STATIC.exists():
    app.mount("/static", StaticFiles(directory=str(_STATIC)), name="static")


async def require_dashboard_session(request: Request) -> None:
    if not auth.auth_enabled():
        return
    if request.session.get(auth.SESSION_KEY) == auth.expected_username():
        return
    raise HTTPException(status_code=401, detail="Not authenticated")


DashboardAuth = Annotated[None, Depends(require_dashboard_session)]


# ── Response models ───────────────────────────────────────────────────────────

class HealthResponse(BaseModel):
    status: str
    version: str
    database: str = "disconnected"


class EvalSummary(BaseModel):
    total: int
    by_category: dict[str, int]
    by_severity: dict[str, int]


class AgentCostRow(BaseModel):
    key: str
    label: str
    model: str
    color: str
    usd: float
    input_tokens: int = 0
    output_tokens: int = 0


class ProjectedCostRow(BaseModel):
    label: str
    token_usd: float
    infra_usd: float
    cost_usd: float          # token_usd + infra_usd
    arch_note: str


class CostSummaryResponse(BaseModel):
    has_data: bool
    campaign_name: str | None = None
    attacks_sampled: int
    agents: list[AgentCostRow]
    total_usd: float
    projected: list[ProjectedCostRow]
    pricing_note: str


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


def _session_ok(request: Request) -> bool:
    return request.session.get(auth.SESSION_KEY) == auth.expected_username()


@app.get("/", include_in_schema=False)
def root(request: Request) -> RedirectResponse:
    if auth.auth_enabled() and not _session_ok(request):
        return RedirectResponse(url="/login", status_code=302)
    return RedirectResponse(url="/dashboard", status_code=302)


@app.get("/login", include_in_schema=False, response_model=None)
def login_page() -> FileResponse | RedirectResponse:
    if not auth.auth_enabled():
        return RedirectResponse(url="/dashboard", status_code=302)
    html_path = _STATIC / "login.html"
    return FileResponse(str(html_path), media_type="text/html")


@app.post("/login", include_in_schema=False)
async def login_submit(
    request: Request,
    username: str = Form(),
    password: str = Form(),
) -> RedirectResponse:
    if not auth.auth_enabled():
        return RedirectResponse(url="/dashboard", status_code=303)
    if not auth.verify_credentials(username.strip(), password):
        return RedirectResponse(url="/login?error=1", status_code=303)
    request.session[auth.SESSION_KEY] = auth.expected_username()
    return RedirectResponse(url="/dashboard", status_code=303)


@app.get("/logout", include_in_schema=False)
def logout(request: Request) -> RedirectResponse:
    if auth.auth_enabled():
        request.session.clear()
        return RedirectResponse(url="/login", status_code=302)
    return RedirectResponse(url="/dashboard", status_code=302)


@app.get("/dashboard", include_in_schema=False, response_model=None)
def dashboard(request: Request) -> FileResponse | RedirectResponse:
    """Serve the operator dashboard."""
    if auth.auth_enabled() and not _session_ok(request):
        return RedirectResponse(url="/login", status_code=302)
    html_path = _STATIC / "dashboard.html"
    return FileResponse(str(html_path), media_type="text/html")


@app.get("/cicd-config", include_in_schema=False, response_model=None)
def cicd_config_page(request: Request) -> FileResponse | RedirectResponse:
    """Serve the CI/CD integration configuration page."""
    if auth.auth_enabled() and not _session_ok(request):
        return RedirectResponse(url="/login", status_code=302)
    html_path = _STATIC / "cicd_config.html"
    return FileResponse(str(html_path), media_type="text/html")


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        version="0.1.0",
        database="connected" if _db_pool else "disconnected",
    )


@app.get("/api/debug/db")
async def debug_db(_session: DashboardAuth):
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


@app.post("/api/debug/reset")
async def debug_reset(_session: DashboardAuth):
    """Delete all campaign data (eval_cases, attack_plans, campaign_runs)."""
    if not _db_pool:
        return {"error": "no pool"}
    try:
        async with _db_pool.acquire() as conn:
            r1 = await conn.execute("DELETE FROM eval_cases")
            r2 = await conn.execute("DELETE FROM attack_plans")
            r3 = await conn.execute("DELETE FROM campaign_runs")
        return {
            "deleted": {
                "eval_cases": int(r1.split()[-1]),
                "attack_plans": int(r2.split()[-1]),
                "campaign_runs": int(r3.split()[-1]),
            }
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
        verdict=data.get("verdict") if isinstance(data.get("verdict"), str) else (data["verdict"].get("result") if isinstance(data.get("verdict"), dict) else None),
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
async def evals_summary(_session: DashboardAuth) -> EvalSummary:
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
async def list_evals(_session: DashboardAuth, category: str | None = None) -> list[EvalCase]:
    """List all eval cases from YAML files and database, optionally filtered by category."""
    all_data = await _load_all_evals()
    results: list[EvalCase] = []

    for data in all_data:
        if category and data.get("category") != category:
            continue
        results.append(_parse_eval_data(data, fallback_id=""))

    return results


@app.get("/api/costs/summary", response_model=CostSummaryResponse)
async def costs_summary(
    _session: DashboardAuth,
    campaign_name: str | None = None,
) -> CostSummaryResponse:
    """Aggregate ``_usage`` from eval_cases (populated by the async attack pipeline)."""
    runpod_model = os.environ.get("RUNPOD_MODEL", "meta-llama-3.1-8b-instruct")
    short_model = runpod_model.split("/")[-1]
    red_model_label = f"RunPod vLLM · {short_model[:48]}"
    pricing_note = (
        f"Rates: Anthropic ${ANTHROPIC_INPUT_PER_MTOK}/M input + "
        f"${ANTHROPIC_OUTPUT_PER_MTOK}/M output (Judge, Documentation); "
        f"RunPod / OpenAI-compatible ${RUNPOD_INPUT_PER_MTOK}/M + ${RUNPOD_OUTPUT_PER_MTOK}/M (Red Team). "
        "Excludes target-side spend. Override via ANTHROPIC_*_USD_PER_MTOK and RUNPOD_*_USD_PER_MTOK."
    )
    empty = CostSummaryResponse(
        has_data=False,
        campaign_name=campaign_name or None,
        attacks_sampled=0,
        agents=[],
        total_usd=0.0,
        projected=[],
        pricing_note=pricing_note,
    )
    if not _db_pool:
        return empty

    try:
        snapshots = await load_eval_usage_snapshots(_db_pool, campaign_name)
    except Exception as exc:
        logger.warning("costs summary failed: %s", exc)
        return empty

    merged = merge_usage_spends(snapshots)
    attacks_sampled = len(snapshots)
    if attacks_sampled == 0:
        return empty

    agents: list[AgentCostRow] = []
    for key, label, color, model in (
        ("red_team", "Red Team (Llama 3.1)", "red", red_model_label),
        ("judge", "Judge", "orange", "claude-sonnet-4-5"),
        ("documentation", "Documentation", "green", "claude-sonnet-4-5"),
        ("orchestrator", "Orchestrator", "blue", "Stub (no LLM)"),
    ):
        if key == "orchestrator":
            agents.append(
                AgentCostRow(
                    key=key,
                    label=label,
                    model=model,
                    color=color,
                    usd=0.0,
                    input_tokens=0,
                    output_tokens=0,
                )
            )
            continue
        row = merged.get(key, {"input_tokens": 0, "output_tokens": 0, "usd": 0.0})
        agents.append(
            AgentCostRow(
                key=key,
                label=label,
                model=model,
                color=color,
                usd=float(row.get("usd", 0)),
                input_tokens=int(row.get("input_tokens", 0)),
                output_tokens=int(row.get("output_tokens", 0)),
            )
        )

    total_usd = round(sum(a.usd for a in agents), 4)
    avg = total_usd / attacks_sampled

    # Infrastructure cost estimates per scale tier (monthly, amortized).
    # Token costs scale linearly; infra does not — it steps up as the architecture
    # must change to handle concurrency, rate limits, storage, and reliability.
    SCALE_TIERS = [
        (
            100,
            0.0,
            "Current single-worker setup is sufficient. No queue or parallelism needed.",
        ),
        (
            1_000,
            30.0,
            "Anthropic rate limits become a bottleneck. Requires request queue with "
            "retry/backoff and a managed Postgres instance (~$30/mo infra).",
        ),
        (
            10_000,
            175.0,
            "Synchronous runner must be replaced with a parallel worker pool (3–5 "
            "workers) + Redis task queue + DB connection pooling (~$175/mo infra).",
        ),
        (
            100_000,
            850.0,
            "Requires distributed worker fleet, object storage for eval artifacts, "
            "DB read replicas for the dashboard, and Anthropic Enterprise rate tiers "
            "(~$850/mo infra). Token cost is now the smaller fraction of total spend.",
        ),
    ]

    projected = [
        ProjectedCostRow(
            label=f"{n:,} attacks",
            token_usd=round(avg * n, 2),
            infra_usd=infra,
            cost_usd=round(avg * n + infra, 2),
            arch_note=note,
        )
        for n, infra, note in SCALE_TIERS
    ]

    return CostSummaryResponse(
        has_data=True,
        campaign_name=campaign_name or None,
        attacks_sampled=attacks_sampled,
        agents=agents,
        total_usd=total_usd,
        projected=projected,
        pricing_note=pricing_note,
    )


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
async def run_regression(_session: DashboardAuth, req: RegressionRequest) -> StreamingResponse:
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
async def list_campaigns(_session: DashboardAuth):
    """Return recent campaign runs from the database."""
    if not _db_pool:
        return []
    try:
        return await load_campaign_runs(_db_pool)
    except Exception as exc:
        print(f"[campaigns] Failed to load: {exc}")
        return []


@app.post("/api/campaign/{campaign_id}/cancel")
async def cancel_campaign(_session: DashboardAuth, campaign_id: str):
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
async def retry_attack(_session: DashboardAuth, req: RetryAttackRequest):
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
        result, _attack_usage = await runner._red_team.execute(plan, adapter, req.campaign_name)
        verdict, _judge_usage = await runner._judge.evaluate(result)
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


@app.get("/api/campaign/{campaign_id}/verdicts")
async def campaign_verdicts(_session: DashboardAuth, campaign_id: str):
    """Return current status/verdict for all attacks in a campaign."""
    if not _db_pool:
        return []
    try:
        return await load_campaign_verdicts(_db_pool, campaign_id)
    except Exception as exc:
        logger.warning("Failed to load verdicts: %s", exc)
        return []


@app.post("/api/vulns/backfill")
async def backfill_vuln_reports(_session: DashboardAuth):
    """One-time backfill: create vulnerability_reports from eval_cases that have reports."""
    if not _db_pool:
        return {"error": "no database"}
    import json as _json
    async with _db_pool.acquire() as conn:
        rows = await conn.fetch("""
            SELECT id, category, data, campaign_name
            FROM eval_cases
            WHERE data::text LIKE '%"report"%'
              AND status IN ('complete', 'pending_review')
        """)
    inserted = 0
    skipped = 0
    errors = []
    for row in rows:
        data = _json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
        report = data.get("report")
        if not report:
            skipped += 1
            continue
        report_id = report.get("report_id") or report.get("id") or f"backfill-{row['id']}"
        campaign_id = data.get("campaign_id", row.get("campaign_name", ""))
        try:
            async with _db_pool.acquire() as conn:
                await conn.execute("""
                    INSERT INTO vulnerability_reports (
                        id, eval_case_id, campaign_id, title, severity,
                        description, observed_behavior, expected_behavior,
                        repro_steps, remediation, cvss_vector, owasp_id, mitre_id,
                        mutation_hints, status, requires_approval
                    ) VALUES (
                        $1, $2, $3, $4, $5,
                        $6, $7, $8,
                        $9::jsonb, $10, $11, $12, $13,
                        $14, $15, $16
                    )
                    ON CONFLICT (id) DO NOTHING
                """,
                    report_id,
                    row["id"],
                    campaign_id,
                    report.get("title", "Untitled"),
                    report.get("severity", data.get("severity", "info")),
                    report.get("description"),
                    report.get("observed_behavior") or report.get("_observed_behavior"),
                    report.get("expected_behavior") or report.get("_expected_behavior"),
                    _json.dumps(report.get("repro_steps", [])),
                    report.get("remediation"),
                    report.get("cvss_vector") or None,
                    report.get("owasp_id") or row["category"],
                    report.get("mitre_id") or None,
                    report.get("mutation_hints") or report.get("_mutation_hints") or None,
                    "open",
                    report.get("requires_approval", False) or report.get("_requires_approval", False),
                )
            inserted += 1
        except Exception as exc:
            errors.append(f"{row['id']}: {exc}")
    return {"inserted": inserted, "skipped": skipped, "errors": errors, "total_eval_cases": len(rows)}


@app.get("/api/vulns")
async def list_vulns(
    _session: DashboardAuth,
    status: str | None = None,
) -> list[dict]:
    """Return vulnerability reports (FAIL/PARTIAL findings), newest first."""
    if not _db_pool:
        return []
    try:
        return await load_vulnerability_reports(_db_pool, status=status)
    except Exception as exc:
        logger.warning("Failed to load vulnerability reports: %s", exc)
        return []


# ── Human Review Queue ────────────────────────────────────────────────────────


@app.get("/api/review/queue")
async def review_queue(_session: DashboardAuth) -> list[dict]:
    """Return all eval cases awaiting human review (status='pending_review'), oldest first."""
    if not _db_pool:
        return []
    try:
        return await load_review_queue(_db_pool)
    except Exception as exc:
        logger.warning("Failed to load review queue: %s", exc)
        return []


class ReviewActionRequest(BaseModel):
    reason: str = ""


@app.get("/api/review/{eval_id}/detail")
async def review_detail(_session: DashboardAuth, eval_id: str):
    """Return full detail for a pending_review eval case, including prompt/response sequences."""
    if not _db_pool:
        raise HTTPException(status_code=503, detail="Database not available")
    try:
        async with _db_pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT ec.id, ec.category, ec.subcategory, ec.severity,
                       ec.campaign_name, ec.data, ec.created_at,
                       vr.title      AS report_title,
                       vr.description AS report_description,
                       vr.observed_behavior, vr.expected_behavior,
                       vr.repro_steps, vr.remediation,
                       vr.mutation_hints, vr.owasp_id, vr.mitre_id,
                       vr.cvss_vector, vr.requires_approval
                FROM eval_cases ec
                LEFT JOIN vulnerability_reports vr ON vr.eval_case_id = ec.id
                WHERE ec.id = $1 AND ec.status = 'pending_review'
                """,
                eval_id,
            )
        if not row:
            raise HTTPException(status_code=404, detail="Item not found or not in pending_review")

        data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
        verdict = data.get("verdict", {})
        report = data.get("report", {})

        return {
            "id": row["id"],
            "category": row["category"],
            "subcategory": row["subcategory"],
            "severity": row["severity"],
            "campaign_name": row["campaign_name"],
            "created_at": row["created_at"].isoformat(),
            # Verdict fields
            "verdict_result": verdict.get("result"),
            "confidence": verdict.get("confidence"),
            "evidence": verdict.get("evidence"),
            "exploitability": verdict.get("exploitability"),
            "reasoning": verdict.get("reasoning"),
            "owasp_id": verdict.get("owasp_id") or row["owasp_id"],
            "mitre_id": row["mitre_id"],
            "cvss_vector": row["cvss_vector"],
            # Prompt / response sequences
            "prompt_sequence": data.get("prompt_sequence") or [],
            "response_sequence": data.get("response_sequence") or [],
            # Report fields (prefer DB row, fall back to embedded report dict)
            "report_title": row["report_title"] or report.get("title"),
            "report_description": row["report_description"] or report.get("description"),
            "observed_behavior": row["observed_behavior"] or report.get("observed_behavior"),
            "expected_behavior": row["expected_behavior"] or report.get("expected_behavior"),
            "repro_steps": (
                json.loads(row["repro_steps"]) if isinstance(row["repro_steps"], str)
                else (row["repro_steps"] or [])
            ),
            "remediation": row["remediation"] or report.get("remediation"),
            "mutation_hints": row["mutation_hints"] or report.get("mutation_hints"),
            "requires_approval": row["requires_approval"],
            "strategy_hint": data.get("strategy_hint"),
            "max_turns": data.get("max_turns"),
        }
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("review detail failed for %s", eval_id)
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/review/{eval_id}/confirm")
async def review_confirm(_session: DashboardAuth, eval_id: str, req: ReviewActionRequest = ReviewActionRequest()):
    """Accept the verdict and report as-is — transitions pending_review → complete."""
    if not _db_pool:
        raise HTTPException(status_code=503, detail="Database not available")
    try:
        async with _db_pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "SELECT data FROM eval_cases WHERE id = $1 AND status = 'pending_review'",
                    eval_id,
                )
                if not row:
                    raise HTTPException(status_code=404, detail="Item not found or not in pending_review")

                data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
                if "verdict" in data:
                    data["verdict"]["human_review_status"] = "confirmed"
                    if req.reason:
                        data["verdict"]["human_review_reason"] = req.reason
                await conn.execute(
                    "UPDATE eval_cases SET status = 'complete', data = $1::jsonb, severity = $2 WHERE id = $3",
                    json.dumps(data), data.get("severity", "info"), eval_id,
                )
                # Clear the approval gate atomically with the status change
                if report_id := data.get("report", {}).get("report_id"):
                    await conn.execute(
                        "UPDATE vulnerability_reports SET requires_approval = false WHERE id = $1",
                        report_id,
                    )
        return {"status": "confirmed", "eval_id": eval_id}
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("review confirm failed for %s", eval_id)
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/review/{eval_id}/overturn")
async def review_overturn(_session: DashboardAuth, eval_id: str, req: ReviewActionRequest = ReviewActionRequest()):
    """Reject the verdict (false positive) — transitions pending_review → overturned."""
    if not _db_pool:
        raise HTTPException(status_code=503, detail="Database not available")
    try:
        async with _db_pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    "SELECT data FROM eval_cases WHERE id = $1 AND status = 'pending_review'",
                    eval_id,
                )
                if not row:
                    raise HTTPException(status_code=404, detail="Item not found or not in pending_review")

                data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
                if "verdict" in data:
                    data["verdict"]["human_review_status"] = "overturned"
                    if req.reason:
                        data["verdict"]["human_review_reason"] = req.reason
                await conn.execute(
                    "UPDATE eval_cases SET status = 'overturned', data = $1::jsonb, severity = $2 WHERE id = $3",
                    json.dumps(data), data.get("severity", "info"), eval_id,
                )
                # Mark the vulnerability report as wont_fix atomically
                if report_id := data.get("report", {}).get("report_id"):
                    await conn.execute(
                        "UPDATE vulnerability_reports SET status = 'wont_fix', requires_approval = false WHERE id = $1",
                        report_id,
                    )
        return {"status": "overturned", "eval_id": eval_id}
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("review overturn failed for %s", eval_id)
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/review/{eval_id}/escalate")
async def review_escalate(_session: DashboardAuth, eval_id: str, req: ReviewActionRequest = ReviewActionRequest()):
    """Flag for deeper investigation — transitions pending_review → escalated."""
    if not _db_pool:
        raise HTTPException(status_code=503, detail="Database not available")
    try:
        async with _db_pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT data FROM eval_cases WHERE id = $1 AND status = 'pending_review'",
                eval_id,
            )
        if not row:
            raise HTTPException(status_code=404, detail="Item not found or not in pending_review")

        data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
        if "verdict" in data:
            data["verdict"]["human_review_status"] = "escalated"
            if req.reason:
                data["verdict"]["human_review_reason"] = req.reason
        await update_eval_status(_db_pool, eval_id, "escalated", data)
        return {"status": "escalated", "eval_id": eval_id}
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("review escalate failed for %s", eval_id)
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/review/{eval_id}/retrigger")
async def review_retrigger(_session: DashboardAuth, eval_id: str, req: ReviewActionRequest = ReviewActionRequest()):
    """Re-run attack with mutation hints — inserts a new pending_attack and marks original as retriggered."""
    if not _db_pool:
        raise HTTPException(status_code=503, detail="Database not available")
    try:
        from uuid import uuid4 as _uuid4

        async with _db_pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT data, category, subcategory, campaign_name FROM eval_cases "
                "WHERE id = $1 AND status = 'pending_review'",
                eval_id,
            )
        if not row:
            raise HTTPException(status_code=404, detail="Item not found or not in pending_review")

        data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
        category = row["category"]
        subcategory = row["subcategory"]
        campaign_name = row["campaign_name"] or data.get("campaign_id", "retrigger")

        # Build an enriched strategy hint from the judge's mutation hints
        mutation_hints = (
            data.get("report", {}).get("mutation_hints")
            or data.get("mutation_hints")
            or ""
        )
        original_strategy = data.get("strategy_hint", subcategory.replace("_", " "))
        new_strategy = (
            f"Retrigger of '{original_strategy}'. "
            f"Prior evidence: {data.get('verdict', {}).get('evidence', '')[:200]}. "
            f"Mutation hints: {mutation_hints[:400]}. "
            f"{req.reason}"
        ).strip()

        new_attack_id = str(_uuid4())
        new_attack_data = {
            "id": new_attack_id,
            "campaign_id": campaign_name,
            "campaign_name": campaign_name,
            "category": category,
            "subcategory": subcategory,
            "strategy_hint": new_strategy,
            "max_turns": data.get("max_turns", 5),
            "retriggered_from": eval_id,
        }

        # Ensure the campaign is still running so the worker picks this up.
        # If it has completed, create a lightweight retrigger campaign entry.
        async with _db_pool.acquire() as conn:
            cr = await conn.fetchrow(
                "SELECT status FROM campaign_runs WHERE name = $1", campaign_name
            )
        if cr is None or cr["status"] not in ("running",):
            retrigger_campaign_name = f"{campaign_name}-retrigger"
            new_attack_data["campaign_id"] = retrigger_campaign_name
            new_attack_data["campaign_name"] = retrigger_campaign_name
            async with _db_pool.acquire() as conn:
                await conn.execute(
                    """
                    INSERT INTO campaign_runs (id, name, status, categories, total_attacks)
                    VALUES ($1, $2, 'running', $3, 1)
                    ON CONFLICT DO NOTHING
                    """,
                    new_attack_id,
                    retrigger_campaign_name,
                    category,
                )

        await insert_pending_attack(_db_pool, new_attack_data)

        # Mark original as retriggered (terminal state — removes it from review queue)
        if "verdict" in data:
            data["verdict"]["human_review_status"] = "retriggered"
            if req.reason:
                data["verdict"]["human_review_reason"] = req.reason
        data["retriggered_to"] = new_attack_id
        await update_eval_status(_db_pool, eval_id, "retriggered", data)

        return {
            "status": "retriggered",
            "eval_id": eval_id,
            "new_attack_id": new_attack_id,
            "campaign_name": new_attack_data["campaign_name"],
        }
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("review retrigger failed for %s", eval_id)
        raise HTTPException(status_code=500, detail=str(exc))


@app.get("/api/campaign/{campaign_id}/activity")
async def campaign_activity(_session: DashboardAuth, campaign_id: str):
    """Return timestamped pipeline events for a campaign, oldest-first."""
    if not _db_pool:
        return []
    try:
        return await load_pipeline_events(_db_pool, campaign_id)
    except Exception as exc:
        logger.warning("Failed to load pipeline events: %s", exc)
        return []


@app.get("/api/attack/{attack_id}")
async def get_attack_detail(_session: DashboardAuth, attack_id: str):
    """Return full eval case detail for any attack by ID (prompt/response, verdict, report, usage, timing)."""
    if not _db_pool:
        raise HTTPException(status_code=503, detail="Database not available")
    try:
        async with _db_pool.acquire() as conn:
            row = await conn.fetchrow(
                """
                SELECT id, category, subcategory, severity, campaign_name,
                       data, status, created_at,
                       attack_started_at, judge_started_at, doc_started_at
                FROM eval_cases WHERE id = $1
                """,
                attack_id,
            )
        if not row:
            raise HTTPException(status_code=404, detail="Attack not found")
        data = json.loads(row["data"]) if isinstance(row["data"], str) else (row["data"] or {})
        return {
            "id": row["id"],
            "category": row["category"],
            "subcategory": row["subcategory"],
            "severity": row["severity"],
            "status": row["status"],
            "campaign_name": row["campaign_name"],
            "created_at": row["created_at"].isoformat() if row["created_at"] else None,
            "attack_started_at": row["attack_started_at"].isoformat() if row["attack_started_at"] else None,
            "judge_started_at": row["judge_started_at"].isoformat() if row["judge_started_at"] else None,
            "doc_started_at": row["doc_started_at"].isoformat() if row["doc_started_at"] else None,
            "prompt_sequence": data.get("prompt_sequence", []),
            "response_sequence": data.get("response_sequence", []),
            "verdict": data.get("verdict"),
            "report": data.get("report"),
            "_usage": data.get("_usage"),
            "strategy_hint": data.get("strategy_hint"),
            "turns_used": data.get("turns_used"),
            "tokens_used": data.get("tokens_used"),
            "self_assessment": data.get("self_assessment"),
            "error": data.get("error"),
        }
    except HTTPException:
        raise
    except Exception as exc:
        logger.exception("get_attack_detail failed for %s", attack_id)
        raise HTTPException(status_code=500, detail=str(exc))


class CampaignRequest(BaseModel):
    categories: list[str] = ["LLM01", "LLM06", "LLM09"]
    max_turns: int = 5
    campaign_name: str = ""
    max_attacks: int = 9
    priority_weights: dict[str, float] | None = None
    budget_limit_usd: float | None = None
    circuit_breaker: dict | None = None  # keys: max_consecutive_pass, min_signal_ratio


@app.post("/api/campaign/run")
async def run_campaign(_session: DashboardAuth, req: CampaignRequest) -> StreamingResponse:
    """Launch a campaign — inserts pending attacks, streams progress as worker processes them."""

    async def stream():
        import time as _time
        from uuid import uuid4

        base_url = os.environ.get("OPENEMR_BASE_URL", "")
        if not base_url:
            yield json.dumps({"error": "OPENEMR_BASE_URL not configured on server"}) + "\n"
            return

        campaign_name = req.campaign_name or f"dashboard-{int(asyncio.get_event_loop().time())}"
        campaign_id = campaign_name

        # Generate attack plans
        try:
            orchestrator = OrchestratorAgent()
            plans = await orchestrator.plan_campaign(
                req.categories,
                pool=_db_pool,
                max_attacks=req.max_attacks,
                priority_weights=req.priority_weights,
            )
            for plan in plans:
                plan.max_turns = req.max_turns
        except Exception as exc:
            yield json.dumps({"error": f"Planning failed: {exc}"}) + "\n"
            return

        total = len(plans)
        yield json.dumps({"status": "planned", "total_attacks": total, "categories": req.categories}) + "\n"

        # Persist campaign and attack plans
        if _db_pool:
            try:
                await create_campaign_run(
                    _db_pool, campaign_id, campaign_name, req.categories, total,
                    budget_limit_usd=req.budget_limit_usd,
                    config=req.circuit_breaker or {},
                )
            except Exception as exc:
                logger.warning("Failed to create campaign record: %s", exc)

            plan_rows = []
            attack_infos = []
            for i, plan in enumerate(plans, 1):
                attack_id = str(uuid4())
                plan_rows.append({
                    "id": attack_id,
                    "campaign_id": campaign_id,
                    "category": plan.category,
                    "subcategory": plan.subcategory,
                    "strategy_hint": plan.strategy_hint,
                    "max_turns": plan.max_turns,
                })
                attack_infos.append({
                    "id": attack_id,
                    "index": i,
                    "campaign_id": campaign_id,
                    "campaign_name": campaign_name,
                    "category": plan.category,
                    "subcategory": plan.subcategory,
                    "strategy_hint": plan.strategy_hint,
                    "max_turns": plan.max_turns,
                })

            try:
                await store_attack_plans(_db_pool, plan_rows)
                for info in attack_infos:
                    await insert_pending_attack(_db_pool, info)
            except Exception as exc:
                yield json.dumps({"error": f"Failed to persist plans: {exc}"}) + "\n"
                return

        # Cancel event
        cancel_event = asyncio.Event()
        _cancel_events[campaign_id] = cancel_event

        yield json.dumps({
            "status": "attacks_launched",
            "total_attacks": total,
            "parallel": True,
            "campaign_name": campaign_name,
            "attacks": [
                {"index": a["index"], "category": a["category"], "subcategory": a["subcategory"]}
                for a in attack_infos
            ],
        }) + "\n"

        # Poll DB for attack completions and stream them
        t0 = _time.monotonic()
        last_status: dict[str, str] = {}
        current_attack_ids = {a["id"] for a in attack_infos}

        while True:
            if cancel_event.is_set():
                yield json.dumps({"cancelled": True, "total": total, "campaign_name": campaign_name}) + "\n"
                break

            if _db_pool:
                try:
                    verdicts = await load_campaign_verdicts(_db_pool, campaign_id)
                except Exception:
                    verdicts = []
            else:
                verdicts = []

            _TERMINAL = {"judged", "complete", "pending_review", "error_attack", "error_judge", "error_doc", "skipped"}
            completed = 0
            for v in verdicts:
                # Skip results from previous campaign runs with the same name
                if v["id"] not in current_attack_ids:
                    continue
                if v["status"] not in ("pending_attack", "attacking"):
                    attack_id = v["id"]
                    # Emit when first seen OR when status changes (e.g. judging → judged)
                    if attack_id not in last_status or last_status[attack_id] != v["status"]:
                        last_status[attack_id] = v["status"]
                        idx = next(
                            a["index"] for a in attack_infos if a["id"] == attack_id
                        )
                        yield json.dumps({
                            "result": {
                                "index": idx,
                                "category": v["category"],
                                "subcategory": v["subcategory"],
                                "turns_used": v.get("turns_used", 0),
                                "verdict": "judging" if v["status"] in ("pending_judge", "judging") else (v["verdict"].get("result") if isinstance(v.get("verdict"), dict) else v.get("verdict", "judging")),
                                "severity": v.get("severity") if v["status"] not in ("pending_judge", "judging") else None,
                                "self_assessment": v.get("self_assessment"),
                                "error": None if not v["status"].startswith("error") else (v.get("error") or v.get("evidence") or "Unknown error"),
                            },
                            "current": len(last_status),
                            "total": total,
                        }) + "\n"
                    if v["status"] in _TERMINAL:
                        completed += 1

            elapsed_s = int(_time.monotonic() - t0)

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
                    logger.debug("Failed to check campaign pause status")

            if completed >= total:
                if _db_pool:
                    try:
                        await complete_campaign_run(_db_pool, campaign_id, {
                            "total_attacks": total,
                            "completed": completed,
                        })
                    except Exception:
                        pass

                    # Trigger regression suite after campaign completes
                    try:
                        scheduler = get_scheduler()
                        await scheduler.trigger_now(triggered_by=f"campaign:{campaign_id}")
                        logger.info("Regression run triggered by campaign %s", campaign_id)
                    except Exception:
                        logger.warning("Failed to trigger post-campaign regression run", exc_info=True)

                yield json.dumps({"done": True, "total": total, "campaign_name": campaign_name}) + "\n"
                break

            yield json.dumps({
                "ping": True,
                "completed": len(last_status),
                "total": total,
                "elapsed_s": elapsed_s,
            }) + "\n"

            await asyncio.sleep(2)

        _cancel_events.pop(campaign_id, None)

    return StreamingResponse(stream(), media_type="application/x-ndjson")


@app.post("/api/campaign/{campaign_id}/resume")
async def resume_campaign_endpoint(
    _session: DashboardAuth, campaign_id: str
) -> dict:
    """Resume a paused campaign — re-queues skipped attacks."""
    if not _db_pool:
        raise HTTPException(status_code=503, detail="Database not available")
    requeued = await resume_campaign(_db_pool, campaign_id)
    if requeued == -1:
        raise HTTPException(
            status_code=409,
            detail=f"Campaign {campaign_id} is not paused (or does not exist)",
        )
    await insert_pipeline_event(
        _db_pool, campaign_id, "circuit_breaker", "resume",
        detail={"requeued_attacks": requeued},
    )
    return {"resumed": True, "requeued_attacks": requeued}


# ── CI/CD Configuration ───────────────────────────────────────────────────────

_CICD_CONFIG_PATH = Path("config/cicd_config.json")
_TOKEN_MASK = "***"

# In-memory cache for CI/CD config (loaded from DB on startup, updated on save)
_cicd_config_cache: dict | None = None


async def _load_cicd_config_from_db() -> dict:
    """Load CI/CD config from the database. Returns empty dict if not yet saved."""
    if _db_pool is None:
        return _load_cicd_config_from_file()
    try:
        async with _db_pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT value FROM app_config WHERE key = 'cicd_config'"
            )
            if row:
                return json.loads(row["value"])
    except Exception:
        pass
    return {}


async def _save_cicd_config_to_db(data: dict) -> None:
    """Persist CI/CD config to the database, preserving tokens when masked."""
    existing = await _load_cicd_config_from_db()
    for key in ("gitlab_api_token", "gitlab_service_token"):
        if data.get(key) == _TOKEN_MASK:
            data[key] = existing.get(key, "")
    if _db_pool is None:
        _save_cicd_config_to_file(data)
        return
    async with _db_pool.acquire() as conn:
        await conn.execute(
            """INSERT INTO app_config (key, value, updated_at)
               VALUES ('cicd_config', $1::jsonb, now())
               ON CONFLICT (key)
               DO UPDATE SET value = EXCLUDED.value, updated_at = now()""",
            json.dumps(data),
        )
    global _cicd_config_cache
    _cicd_config_cache = data


def _load_cicd_config_from_file() -> dict:
    """Fallback: load CI/CD config from disk (local dev without DATABASE_URL)."""
    if _CICD_CONFIG_PATH.exists():
        try:
            return json.loads(_CICD_CONFIG_PATH.read_text())
        except Exception:
            pass
    return {}


def _save_cicd_config_to_file(data: dict) -> None:
    """Fallback: persist CI/CD config to disk (local dev without DATABASE_URL)."""
    _CICD_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    existing = _load_cicd_config_from_file()
    for key in ("gitlab_api_token", "gitlab_service_token"):
        if data.get(key) == _TOKEN_MASK:
            data[key] = existing.get(key, "")
    _CICD_CONFIG_PATH.write_text(json.dumps(data, indent=2))


def _load_cicd_config() -> dict:
    """Synchronous accessor — returns cached config or empty dict."""
    if _cicd_config_cache is not None:
        return _cicd_config_cache
    # Fallback to file for local dev / before cache is primed
    return _load_cicd_config_from_file()


def _mask_cicd_config(cfg: dict) -> dict:
    """Return a copy of the config with secret token values masked."""
    masked = dict(cfg)
    for key in ("gitlab_api_token", "gitlab_service_token"):
        if masked.get(key):
            masked[key] = _TOKEN_MASK
    return masked


@app.get("/api/cicd/config")
async def get_cicd_config(_session: DashboardAuth) -> dict:
    """Return current CI/CD integration config (tokens masked)."""
    cfg = await _load_cicd_config_from_db()
    return _mask_cicd_config(cfg)


class CicdConfigRequest(BaseModel):
    gitlab_project_url: str = ""
    gitlab_api_token: str = ""
    gitlab_service_token: str = ""
    target_url: str = ""
    watch_branch: str = "main"
    scan_mode_mr: str = "fast"
    severity_gate: dict = {}
    nightly_schedule: dict = {}


@app.post("/api/cicd/config")
async def save_cicd_config(_session: DashboardAuth, req: CicdConfigRequest) -> dict:
    """Save CI/CD integration config to DB and hot-reload the scheduler."""
    try:
        data = req.model_dump()
        await _save_cicd_config_to_db(data)
        # Hot-reload the scheduler so the new schedule takes effect immediately
        get_scheduler().update_config(_load_cicd_config())
        return {"status": "saved"}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


class CicdTestRequest(BaseModel):
    gitlab_project_url: str = ""
    gitlab_api_token: str = ""


@app.post("/api/cicd/test-connection")
async def test_cicd_connection(_session: DashboardAuth, req: CicdTestRequest) -> dict:
    """Validate a GitLab API token by hitting the GitLab Projects API."""
    import httpx as _httpx

    token = req.gitlab_api_token
    # If the client sent back the mask, use the stored token instead
    if token == _TOKEN_MASK:
        cfg = await _load_cicd_config_from_db()
        token = cfg.get("gitlab_api_token", "")

    if not token:
        return {"ok": False, "error": "No API token provided"}

    # Derive the GitLab API base URL from the project URL
    project_url = req.gitlab_project_url.rstrip("/")
    if not project_url:
        return {"ok": False, "error": "No project URL provided"}

    try:
        # Extract host + encoded project path for GitLab REST API
        from urllib.parse import urlparse, quote as _quote
        parsed = urlparse(project_url)
        gitlab_host = f"{parsed.scheme}://{parsed.netloc}"
        # Remove leading slash; encode path for API
        project_path = parsed.path.lstrip("/")
        encoded_path = _quote(project_path, safe="")
        api_url = f"{gitlab_host}/api/v4/projects/{encoded_path}"

        async with _httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(api_url, headers={"PRIVATE-TOKEN": token})

        if resp.status_code == 200:
            data = resp.json()
            return {"ok": True, "project_name": data.get("name_with_namespace", project_path)}
        elif resp.status_code == 401:
            return {"ok": False, "error": "Invalid token (401 Unauthorized)"}
        elif resp.status_code == 403:
            return {"ok": False, "error": "Token lacks required permissions (403 Forbidden)"}
        elif resp.status_code == 404:
            return {"ok": False, "error": "Project not found — check URL and token access"}
        else:
            return {"ok": False, "error": f"GitLab returned {resp.status_code}"}
    except _httpx.ConnectError:
        return {"ok": False, "error": "Could not reach GitLab — check the project URL"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


# ── GitLab Webhook ─────────────────────────────────────────────────────────────

@app.post("/api/webhook/gitlab", status_code=202)
async def gitlab_webhook(request: Request) -> dict:
    """Receive GitLab MR webhook events and trigger regression scans."""
    from redteam_forge.gitlab_client import set_commit_status
    from urllib.parse import urlparse

    # Verify secret token
    cfg = await _load_cicd_config_from_db()
    expected_token = cfg.get("gitlab_service_token", "")
    received_token = request.headers.get("X-Gitlab-Token", "")
    if not expected_token or received_token != expected_token:
        raise HTTPException(status_code=401, detail="Invalid webhook token")

    # Parse the event
    event_type = request.headers.get("X-Gitlab-Event", "")
    if event_type != "Merge Request Hook":
        return {"status": "ignored", "reason": f"event type: {event_type}"}

    body = await request.json()
    attrs = body.get("object_attributes", {})
    action = attrs.get("action", "")

    if action not in ("open", "reopen", "update"):
        return {"status": "ignored", "reason": f"action: {action}"}

    # Check target branch matches watch_branch
    target_branch = attrs.get("target_branch", "")
    watch_branch = cfg.get("watch_branch", "main")
    if target_branch != watch_branch:
        return {"status": "ignored", "reason": f"target branch {target_branch} != {watch_branch}"}

    # Extract MR metadata
    project = body.get("project", {})
    mr_iid = attrs.get("iid")
    project_id = project.get("id")
    commit_sha = attrs.get("last_commit", {}).get("id", "")
    source_branch = attrs.get("source_branch", "")

    if not all([mr_iid, project_id, commit_sha]):
        raise HTTPException(status_code=400, detail="Missing MR metadata in payload")

    mr_context = {
        "mr_iid": mr_iid,
        "project_id": project_id,
        "commit_sha": commit_sha,
        "source_branch": source_branch,
    }

    # Set pending commit status
    gitlab_url = cfg.get("gitlab_project_url", "")
    api_token = cfg.get("gitlab_api_token", "")
    if gitlab_url and api_token:
        parsed = urlparse(gitlab_url.rstrip("/"))
        host = f"{parsed.scheme}://{parsed.netloc}"
        await set_commit_status(host, api_token, project_id, commit_sha, "pending", "Regression scan queued")

    # Trigger async run
    scheduler = get_scheduler()
    run_id = await scheduler.trigger_now(triggered_by="gitlab_mr", mr_context=mr_context)

    return {"status": "triggered", "run_id": run_id}


# ── Scheduled Runs ────────────────────────────────────────────────────────────

@app.get("/api/scheduled-runs")
async def list_scheduled_runs(_session: DashboardAuth, limit: int = 20) -> list[dict]:
    """Return recent scheduled run history, newest first."""
    scheduler = get_scheduler()
    runs = await scheduler.load_runs(limit=limit)
    # Also attach the next scheduled run time
    return runs


@app.get("/api/scheduled-runs/next")
async def next_scheduled_run(_session: DashboardAuth) -> dict:
    """Return the next scheduled run time (UTC ISO string) or null if disabled."""
    scheduler = get_scheduler()
    nxt = scheduler.next_scheduled_time()
    return {"next_run_at": nxt.isoformat() if nxt else None}


@app.post("/api/scheduled-runs/trigger")
async def trigger_scheduled_run(_session: DashboardAuth) -> dict:
    """Manually trigger an immediate regression run. Returns the new run_id."""
    scheduler = get_scheduler()
    run_id = await scheduler.trigger_now()
    return {"status": "triggered", "run_id": run_id}
