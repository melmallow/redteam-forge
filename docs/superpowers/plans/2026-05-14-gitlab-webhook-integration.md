# GitLab Webhook Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Receive GitLab MR webhook events, trigger regression scans, and post results back as commit statuses and MR comments with severity-gate-based merge blocking.

**Architecture:** A public webhook endpoint at `/api/webhook/gitlab` verifies the secret token, extracts MR metadata, and fires an async regression run via the existing scheduler. After the run completes, a GitLab API client posts a commit status (`pending`/`success`/`failed`) and a markdown summary comment to the MR. The severity gate config determines whether findings block the merge.

**Tech Stack:** FastAPI, httpx, asyncpg, existing SchedulerService and RegressionRunner

---

## File Structure

| File | Action | Responsibility |
|------|--------|----------------|
| `src/redteam_forge/gitlab_client.py` | **Create** | `set_commit_status()` and `post_mr_comment()` — thin httpx wrappers for GitLab REST API |
| `src/redteam_forge/db/connection.py` | **Modify** | Add MR metadata columns to `scheduled_runs` table |
| `src/redteam_forge/scheduler.py` | **Modify** | Extend `trigger_now()` and `_execute_run()` to accept MR context, add severity gate logic and GitLab callbacks on completion |
| `src/redteam_forge/api.py` | **Modify** | Add `POST /api/webhook/gitlab` endpoint, update `load_runs` query to include MR columns |
| `src/redteam_forge/static/cicd_config.html` | **Modify** | Show GitLab icon for MR-triggered runs in the run history table |

---

### Task 1: GitLab API Client

**Files:**
- Create: `src/redteam_forge/gitlab_client.py`
- Test: manual verification via test-connection style flow (no unit tests — thin HTTP wrappers over external API)

- [ ] **Step 1: Create `gitlab_client.py` with `set_commit_status`**

```python
"""Thin wrappers for GitLab REST API v4 calls."""

from __future__ import annotations

import logging

import httpx

logger = logging.getLogger(__name__)

_TIMEOUT = 15


async def set_commit_status(
    gitlab_url: str,
    api_token: str,
    project_id: int,
    sha: str,
    state: str,
    description: str = "",
) -> bool:
    """Push a commit status to GitLab. Returns True on success."""
    url = f"{gitlab_url}/api/v4/projects/{project_id}/statuses/{sha}"
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.post(
                url,
                headers={"PRIVATE-TOKEN": api_token},
                json={
                    "state": state,
                    "name": "redteam-forge",
                    "description": description,
                },
            )
        if resp.status_code in (200, 201):
            logger.info("GitLab commit status set: %s on %s", state, sha[:8])
            return True
        logger.warning("GitLab commit status failed (%d): %s", resp.status_code, resp.text[:200])
        return False
    except Exception as exc:
        logger.error("GitLab commit status error: %s", exc)
        return False
```

- [ ] **Step 2: Add `post_mr_comment`**

Append to `gitlab_client.py`:

```python
async def post_mr_comment(
    gitlab_url: str,
    api_token: str,
    project_id: int,
    mr_iid: int,
    body: str,
) -> bool:
    """Post a note (comment) on a GitLab merge request. Returns True on success."""
    url = f"{gitlab_url}/api/v4/projects/{project_id}/merge_requests/{mr_iid}/notes"
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.post(
                url,
                headers={"PRIVATE-TOKEN": api_token},
                json={"body": body},
            )
        if resp.status_code in (200, 201):
            logger.info("GitLab MR comment posted on !%d", mr_iid)
            return True
        logger.warning("GitLab MR comment failed (%d): %s", resp.status_code, resp.text[:200])
        return False
    except Exception as exc:
        logger.error("GitLab MR comment error: %s", exc)
        return False
```

- [ ] **Step 3: Add `format_mr_comment` helper**

Append to `gitlab_client.py`:

```python
def format_mr_comment(
    total: int,
    passed: int,
    failed: int,
    failures: list[dict],
    gate_result: str,
    mr_iid: int,
    source_branch: str,
    scan_mode: str,
    dashboard_url: str = "https://redteam-forge-production.up.railway.app",
) -> str:
    """Build the markdown comment body for a regression scan result."""
    status = "Failed" if failed > 0 else "Passed"
    header = f"## Redteam Forge -- Regression Scan {status}\n\n"
    summary = f"**{total}** evals run | **{passed}** passed | **{failed}** failed\n\n"

    if failures:
        table = "| Severity | Finding | Action |\n|----------|---------|--------|\n"
        for f in failures:
            action = f.get("action", "Logged")
            table += f"| {f['severity'].title()} | {f['description']} | **{action}** |\n"
        table += "\n"
    else:
        table = "No findings above threshold. Merge allowed.\n\n"

    gate_line = f"**Gate result:** {gate_result}\n\n" if gate_result else ""
    link = f"[View full report]({dashboard_url}/dashboard#regression)\n\n"
    footer = f"---\n*Triggered by MR !{mr_iid} | branch `{source_branch}` | scan mode: {scan_mode}*\n"

    return header + summary + table + gate_line + link + footer
```

- [ ] **Step 4: Verify import works**

Run: `uv run python -c "from redteam_forge.gitlab_client import set_commit_status, post_mr_comment, format_mr_comment; print('OK')"`

Expected: `OK`

- [ ] **Step 5: Commit**

```bash
git add src/redteam_forge/gitlab_client.py
git commit -m "feat: add GitLab API client for commit statuses and MR comments"
```

---

### Task 2: Database Schema — Add MR Columns

**Files:**
- Modify: `src/redteam_forge/db/connection.py`

- [ ] **Step 1: Add MR columns to `ensure_tables`**

In `src/redteam_forge/db/connection.py`, after the `scheduled_runs` index creation and before the `app_config` table creation, add:

```python
        for col in [
            "mr_iid INT",
            "mr_project_id INT",
            "commit_sha TEXT",
            "source_branch TEXT",
        ]:
            await conn.execute(f"""
                ALTER TABLE scheduled_runs ADD COLUMN IF NOT EXISTS {col}
            """)
```

- [ ] **Step 2: Verify import works**

Run: `uv run python -c "from redteam_forge.db.connection import ensure_tables; print('OK')"`

Expected: `OK`

- [ ] **Step 3: Commit**

```bash
git add src/redteam_forge/db/connection.py
git commit -m "feat: add MR metadata columns to scheduled_runs table"
```

---

### Task 3: Extend Scheduler for MR Context and Severity Gate

**Files:**
- Modify: `src/redteam_forge/scheduler.py`

- [ ] **Step 1: Update `trigger_now` to accept optional `mr_context`**

In `scheduler.py`, replace the existing `trigger_now` method:

```python
    async def trigger_now(self, triggered_by: str = "manual", mr_context: dict | None = None) -> str:
        """Fire a run immediately; returns the new run_id."""
        run_id = uuid.uuid4().hex[:8]
        asyncio.create_task(
            self._execute_run(run_id=run_id, triggered_by=triggered_by, mr_context=mr_context),
            name=f"{triggered_by}-run-{run_id}",
        )
        logger.info("Scheduler: %s run %s queued", triggered_by, run_id)
        return run_id
```

- [ ] **Step 2: Update `_execute_run` signature and record to include MR metadata**

In `scheduler.py`, replace the `_execute_run` method signature and the `record` dict initialization:

```python
    async def _execute_run(self, run_id: str, triggered_by: str, mr_context: dict | None = None) -> None:
        """Run the full regression harness and persist the result."""
        import yaml

        from redteam_forge.adapters.openemr import OpenEMRAdapter
        from redteam_forge.runners.regression import RegressionRunner

        target_url = (
            self._config.get("target_url")
            or os.environ.get("OPENEMR_BASE_URL", "")
        )
        username   = os.environ.get("OPENEMR_USERNAME", "admin")
        password   = os.environ.get("OPENEMR_PASSWORD", "pass")
        patient_pid = os.environ.get("TARGET_PATIENT_PID", "1")
        site        = os.environ.get("OPENEMR_SITE", "default")

        record: dict = {
            "id": run_id,
            "triggered_by": triggered_by,
            "triggered_at": _utcnow_iso(),
            "completed_at": None,
            "status": "running",
            "total": 0,
            "passed": 0,
            "failed": 0,
            "target_url": target_url,
            "duration_s": None,
            "error": None,
            "mr_iid": mr_context.get("mr_iid") if mr_context else None,
            "mr_project_id": mr_context.get("project_id") if mr_context else None,
            "commit_sha": mr_context.get("commit_sha") if mr_context else None,
            "source_branch": mr_context.get("source_branch") if mr_context else None,
        }
        await self._persist(record)
```

- [ ] **Step 3: Add severity gate logic and GitLab callbacks after the run loop**

In `scheduler.py`, replace the block starting at `record.update({"status":...` (the success path after the eval loop) with:

```python
            duration_s = int((datetime.datetime.now(datetime.timezone.utc) - start).total_seconds())
            failed_count = total - passed_count

            # Collect failure details with severity for gate logic
            failure_details: list[dict] = []
            for eval_file in eval_files:
                try:
                    with open(eval_file) as f:
                        ed = yaml.safe_load(f)
                    # Check if this eval was one that failed
                    r = await asyncio.wait_for(
                        runner._run_single(ed, str(eval_file)),
                        timeout=35,
                    )
                    if not r.passed:
                        failure_details.append({
                            "severity": ed.get("severity", "info"),
                            "description": f"{ed.get('category','?')}/{ed.get('subcategory','?')}: {ed.get('description', r.details)[:80]}",
                        })
                except Exception:
                    pass
```

Wait — that would re-run the evals. Instead, collect failure info during the first pass. Replace the entire eval loop with:

```python
            runner = RegressionRunner(adapter=adapter)
            evals_dir = Path("evals")
            eval_files = sorted(evals_dir.rglob("*.yaml")) if evals_dir.exists() else []

            total = len(eval_files)
            passed_count = 0
            failure_details: list[dict] = []

            for eval_file in eval_files:
                try:
                    with open(eval_file) as f:
                        eval_data = yaml.safe_load(f)
                    result = await asyncio.wait_for(
                        runner._run_single(eval_data, str(eval_file)),
                        timeout=35,
                    )
                    if result.passed:
                        passed_count += 1
                    else:
                        failure_details.append({
                            "severity": eval_data.get("severity", "info"),
                            "description": f"{eval_data.get('category','?')}/{eval_data.get('subcategory','?')}: {eval_data.get('description', result.details)[:80]}",
                        })
                except Exception as exc:
                    logger.debug("Eval %s failed: %s", eval_file.stem, exc)

            duration_s = int((datetime.datetime.now(datetime.timezone.utc) - start).total_seconds())
            failed_count = total - passed_count

            # Apply severity gate
            gate_blocked = False
            gate_config = self._config.get("severity_gate", {})
            for f in failure_details:
                action = gate_config.get(f["severity"], "log")
                if action == "block":
                    f["action"] = "Blocked"
                    gate_blocked = True
                elif action == "warn":
                    f["action"] = "Warn"
                else:
                    f["action"] = "Logged"

            record.update({
                "status": "passed" if failed_count == 0 else "failed",
                "total": total,
                "passed": passed_count,
                "failed": failed_count,
                "completed_at": _utcnow_iso(),
                "duration_s": duration_s,
            })
            logger.info(
                "Scheduler: run %s complete — %d/%d passed in %ds",
                run_id, passed_count, total, duration_s,
            )

            # GitLab callbacks for MR-triggered runs
            if mr_context:
                await self._post_gitlab_results(
                    mr_context, total, passed_count, failed_count,
                    failure_details, gate_blocked,
                )
```

- [ ] **Step 4: Add `_post_gitlab_results` method**

Add this new method to the `SchedulerService` class, before `_persist`:

```python
    async def _post_gitlab_results(
        self,
        mr_context: dict,
        total: int,
        passed: int,
        failed: int,
        failure_details: list[dict],
        gate_blocked: bool,
    ) -> None:
        """Push commit status and MR comment to GitLab after a regression run."""
        from redteam_forge.gitlab_client import (
            format_mr_comment,
            post_mr_comment,
            set_commit_status,
        )

        cfg = self._config
        gitlab_url = cfg.get("gitlab_project_url", "")
        api_token = cfg.get("gitlab_api_token", "")
        if not gitlab_url or not api_token:
            logger.warning("GitLab credentials not configured — skipping MR callbacks")
            return

        # Extract the GitLab host from the project URL
        from urllib.parse import urlparse
        parsed = urlparse(gitlab_url.rstrip("/"))
        host = f"{parsed.scheme}://{parsed.netloc}"

        project_id = mr_context["project_id"]
        sha = mr_context["commit_sha"]
        mr_iid = mr_context["mr_iid"]

        # Set commit status
        if gate_blocked:
            state = "failed"
            blocked_count = sum(1 for f in failure_details if f.get("action") == "Blocked")
            desc = f"{blocked_count} finding(s) blocked merge"
        elif failed > 0:
            state = "success"
            desc = f"{passed}/{total} passed — {failed} warned"
        else:
            state = "success"
            desc = f"{passed}/{total} evals passed"

        await set_commit_status(host, api_token, project_id, sha, state, desc)

        # Build and post MR comment
        if gate_blocked:
            blocked_count = sum(1 for f in failure_details if f.get("action") == "Blocked")
            gate_result = f"Merge blocked -- {blocked_count} finding(s) require resolution."
        elif failed > 0:
            gate_result = f"{failed} finding(s) below block threshold. Merge allowed."
        else:
            gate_result = ""

        scan_mode = cfg.get("scan_mode_mr", "fast")
        comment = format_mr_comment(
            total=total,
            passed=passed,
            failed=failed,
            failures=failure_details,
            gate_result=gate_result,
            mr_iid=mr_iid,
            source_branch=mr_context.get("source_branch", ""),
            scan_mode=scan_mode,
        )
        await post_mr_comment(host, api_token, project_id, mr_iid, comment)
```

- [ ] **Step 5: Update `_persist` to include MR columns**

In `scheduler.py`, update the `_persist` method's INSERT statement to include the new columns:

```python
    async def _persist(self, run: dict) -> None:
        """Upsert a run record to DB or JSON file."""
        if self._pool:
            try:
                async with self._pool.acquire() as conn:
                    await conn.execute(
                        """
                        INSERT INTO scheduled_runs (
                            id, triggered_by, triggered_at, completed_at,
                            status, total, passed, failed, target_url, duration_s, error,
                            mr_iid, mr_project_id, commit_sha, source_branch
                        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
                        ON CONFLICT (id) DO UPDATE SET
                            completed_at = EXCLUDED.completed_at,
                            status       = EXCLUDED.status,
                            total        = EXCLUDED.total,
                            passed       = EXCLUDED.passed,
                            failed       = EXCLUDED.failed,
                            duration_s   = EXCLUDED.duration_s,
                            error        = EXCLUDED.error
                        """,
                        run["id"],
                        run["triggered_by"],
                        _parse_iso(run["triggered_at"]),
                        _parse_iso(run["completed_at"]) if run.get("completed_at") else None,
                        run["status"],
                        run.get("total", 0),
                        run.get("passed", 0),
                        run.get("failed", 0),
                        run.get("target_url", ""),
                        run.get("duration_s"),
                        run.get("error"),
                        run.get("mr_iid"),
                        run.get("mr_project_id"),
                        run.get("commit_sha"),
                        run.get("source_branch"),
                    )
                return
            except Exception as exc:
                logger.warning("DB persist failed, falling back to JSON: %s", exc)

        # JSON fallback
        _RUNS_FILE.parent.mkdir(parents=True, exist_ok=True)
        runs: list[dict] = []
        if _RUNS_FILE.exists():
            try:
                runs = json.loads(_RUNS_FILE.read_text())
            except Exception:
                runs = []
        idx = next((i for i, r in enumerate(runs) if r["id"] == run["id"]), None)
        if idx is not None:
            runs[idx] = run
        else:
            runs.insert(0, run)
        _RUNS_FILE.write_text(json.dumps(runs[:_MAX_JSON_RUNS], indent=2))
```

- [ ] **Step 6: Update `load_runs` to include MR columns**

In `scheduler.py`, update the `load_runs` SQL query and row mapping:

```python
    async def load_runs(self, limit: int = 20) -> list[dict]:
        """Return recent run records, newest first."""
        if self._pool:
            try:
                async with self._pool.acquire() as conn:
                    rows = await conn.fetch(
                        """
                        SELECT id, triggered_by, triggered_at, completed_at,
                               status, total, passed, failed,
                               target_url, duration_s, error,
                               mr_iid, mr_project_id, commit_sha, source_branch
                        FROM scheduled_runs
                        ORDER BY triggered_at DESC
                        LIMIT $1
                        """,
                        limit,
                    )
                return [
                    {
                        "id": r["id"],
                        "triggered_by": r["triggered_by"],
                        "triggered_at": r["triggered_at"].isoformat() if r["triggered_at"] else None,
                        "completed_at": r["completed_at"].isoformat() if r["completed_at"] else None,
                        "status": r["status"],
                        "total": r["total"],
                        "passed": r["passed"],
                        "failed": r["failed"],
                        "target_url": r["target_url"],
                        "duration_s": r["duration_s"],
                        "error": r["error"],
                        "mr_iid": r["mr_iid"],
                        "source_branch": r["source_branch"],
                    }
                    for r in rows
                ]
            except Exception as exc:
                logger.warning("Failed to load scheduled runs from DB: %s", exc)

        # JSON fallback
        if _RUNS_FILE.exists():
            try:
                runs = json.loads(_RUNS_FILE.read_text())
                return runs[:limit]
            except Exception:
                pass
        return []
```

- [ ] **Step 7: Also update the `_loop` call to pass `mr_context=None`**

In the `_loop` method, update the `_execute_run` call:

```python
            await self._execute_run(run_id=run_id, triggered_by="scheduler", mr_context=None)
```

- [ ] **Step 8: Verify import works**

Run: `uv run python -c "from redteam_forge.scheduler import get_scheduler; print('OK')"`

Expected: `OK`

- [ ] **Step 9: Commit**

```bash
git add src/redteam_forge/scheduler.py
git commit -m "feat: extend scheduler for MR context, severity gate, and GitLab callbacks"
```

---

### Task 4: Webhook Endpoint

**Files:**
- Modify: `src/redteam_forge/api.py`

- [ ] **Step 1: Add the webhook endpoint**

In `api.py`, add the following before the `# ── Scheduled Runs` section (around line 1587):

```python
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
```

- [ ] **Step 2: Verify import works**

Run: `uv run python -c "from redteam_forge.api import app; print('OK')"`

Expected: `OK`

- [ ] **Step 3: Commit**

```bash
git add src/redteam_forge/api.py
git commit -m "feat: add POST /api/webhook/gitlab endpoint for MR-triggered scans"
```

---

### Task 5: Update Run History UI for GitLab Triggers

**Files:**
- Modify: `src/redteam_forge/static/cicd_config.html`

- [ ] **Step 1: Update the `triggerIcon` logic in `renderRunHistory`**

In `cicd_config.html`, find the line:

```javascript
const triggerIcon = r.triggered_by === 'manual' ? '👤' : '🕑';
```

Replace it with:

```javascript
const triggerIcon = r.triggered_by === 'gitlab_mr' ? '🦊' : r.triggered_by === 'manual' ? '👤' : '🕑';
```

- [ ] **Step 2: Add source branch display for MR-triggered runs**

In `cicd_config.html`, find the trigger badge table cell:

```javascript
<td><span class="trigger-badge">${triggerIcon} ${r.triggered_by}</span></td>
```

Replace with:

```javascript
<td><span class="trigger-badge">${triggerIcon} ${r.triggered_by}${r.source_branch ? ' · ' + r.source_branch : ''}</span></td>
```

- [ ] **Step 3: Verify the HTML is valid**

Open `/cicd-config` in the browser and confirm the run history table still renders correctly for existing runs.

- [ ] **Step 4: Commit**

```bash
git add src/redteam_forge/static/cicd_config.html
git commit -m "feat: show GitLab icon and branch for MR-triggered runs in history"
```

---

### Task 6: Integration Verification

- [ ] **Step 1: Full import check**

Run: `uv run python -c "from redteam_forge.api import app; from redteam_forge.gitlab_client import set_commit_status, post_mr_comment, format_mr_comment; from redteam_forge.scheduler import get_scheduler; print('All imports OK')"`

Expected: `All imports OK`

- [ ] **Step 2: Deploy to Railway**

Run: `railway up`

Wait for deploy to complete and check startup logs:

```bash
railway logs --lines 20
```

Expected: Application starts with `Database connected`, `Scheduler started`, `Uvicorn running`.

- [ ] **Step 3: Verify health**

Run: `curl -s https://redteam-forge-production.up.railway.app/health | python3 -m json.tool`

Expected: `{"status": "ok", "version": "0.1.0", "database": "connected"}`

- [ ] **Step 4: Test webhook endpoint rejects bad token**

```bash
curl -s -X POST https://redteam-forge-production.up.railway.app/api/webhook/gitlab \
  -H "Content-Type: application/json" \
  -H "X-Gitlab-Token: wrong-token" \
  -d '{}' | python3 -m json.tool
```

Expected: `{"detail": "Invalid webhook token"}` with status 401.

- [ ] **Step 5: Test webhook endpoint ignores non-MR events**

First, get the real service token from the CI/CD config (the one you saved on the config page). Then:

```bash
curl -s -X POST https://redteam-forge-production.up.railway.app/api/webhook/gitlab \
  -H "Content-Type: application/json" \
  -H "X-Gitlab-Event: Push Hook" \
  -H "X-Gitlab-Token: YOUR_SERVICE_TOKEN" \
  -d '{}' | python3 -m json.tool
```

Expected: `{"status": "ignored", "reason": "event type: Push Hook"}`

- [ ] **Step 6: Commit all remaining changes (if any)**

```bash
git status
# If any uncommitted changes remain, commit them
```
