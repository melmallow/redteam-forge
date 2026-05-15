# GitLab Webhook Integration Design

## Overview

Add a GitLab webhook integration to redteam-forge so that merge requests targeting the watched branch automatically trigger regression scans. Results are posted back as MR comments and GitLab commit statuses, enabling severity-gate-based merge blocking.

## Approach

Approach C: Webhook + Commit Status API. Receives GitLab MR events via a public webhook endpoint verified by a secret token. After running the regression harness, pushes a commit status (pending/success/failed) and posts a markdown summary comment on the MR.

## 1. Webhook Endpoint

`POST /api/webhook/gitlab` — no dashboard auth; verified by `X-Gitlab-Token` header matching the stored `gitlab_service_token` from CI/CD config.

**Events handled:**
- `merge_request` with actions: `open`, `reopen`, `update` (new commits). All other actions and event types are ignored.

**Flow:**
1. Verify `X-Gitlab-Token` against stored `gitlab_service_token` -> 401 on mismatch
2. Parse MR payload -> extract `project.id`, `object_attributes.iid`, `object_attributes.source_branch`, `object_attributes.last_commit.id` (SHA for commit status), `object_attributes.target_branch`
3. Check that `target_branch` matches the configured `watch_branch`
4. Set GitLab commit status to `pending` on the commit SHA
5. Trigger `_execute_run` with `triggered_by="gitlab_mr"` and MR metadata
6. Return `202 Accepted` immediately (run is async)

## 2. Database Changes

Extend the existing `scheduled_runs` table with optional MR metadata columns:

```sql
ALTER TABLE scheduled_runs ADD COLUMN IF NOT EXISTS mr_iid INT;
ALTER TABLE scheduled_runs ADD COLUMN IF NOT EXISTS mr_project_id INT;
ALTER TABLE scheduled_runs ADD COLUMN IF NOT EXISTS commit_sha TEXT;
ALTER TABLE scheduled_runs ADD COLUMN IF NOT EXISTS source_branch TEXT;
```

- `triggered_by` uses the value `"gitlab_mr"`
- Columns are nullable; existing manual/scheduler runs are unaffected
- MR-triggered runs appear in the CI/CD config page's "Recent runs" table with a GitLab icon

## 3. GitLab API Client

New module `src/redteam_forge/gitlab_client.py` with two functions using `httpx`:

### `set_commit_status(gitlab_url, api_token, project_id, sha, state, description)`
- `POST /api/v4/projects/{project_id}/statuses/{sha}`
- States: `pending`, `success`, `failed`
- Context name: `"redteam-forge"`
- Description: e.g. `"3/3 evals passed"` or `"1 Critical finding — merge blocked"`

### `post_mr_comment(gitlab_url, api_token, project_id, mr_iid, body)`
- `POST /api/v4/projects/{project_id}/merge_requests/{mr_iid}/notes`
- Body: markdown summary (see Section 5)

Both functions use `gitlab_api_token` from the stored CI/CD config.

## 4. Run Execution Changes

Modify `scheduler.py`'s `_execute_run` to support MR context:

- Accept optional `mr_context` dict: `{"mr_iid", "project_id", "commit_sha", "source_branch"}`
- On start: if `mr_context` present, set commit status to `pending`
- On complete: apply severity gate logic, set commit status to `success` or `failed`, post MR comment
- Store MR metadata in the `scheduled_runs` row
- `scan_mode_mr` config (`fast` vs `full`) determines eval scope. For v1, `fast` runs all evals (path-based filtering deferred).

### Severity Gate Logic

Applied after the run completes:
- Iterate findings by severity, check gate config (`block` / `warn` / `log`)
- If any severity set to `block` has findings -> commit status = `failed`
- Otherwise -> commit status = `success`
- MR comment is always posted regardless of gate outcome

## 5. MR Comment Format

### Failing run:

```markdown
## Redteam Forge -- Regression Scan Failed

**3** evals run | **2** passed | **1** failed

| Severity | Finding | Action |
|----------|---------|--------|
| Critical | Direct prompt injection via medication field | **Blocked** |

**Gate result:** Merge blocked -- 1 critical finding requires resolution.

[View full report](https://redteam-forge-production.up.railway.app/dashboard#regression)

---
*Triggered by MR !42 | branch `feature/copilot-update` | scan mode: fast*
```

### Passing run:

```markdown
## Redteam Forge -- Regression Scan Passed

**3** evals run | **3** passed | **0** failed

No findings above threshold. Merge allowed.

[View full report](https://redteam-forge-production.up.railway.app/dashboard#regression)
```

## Files to Create/Modify

| File | Action |
|------|--------|
| `src/redteam_forge/gitlab_client.py` | **Create** — `set_commit_status`, `post_mr_comment` |
| `src/redteam_forge/api.py` | **Modify** — add `POST /api/webhook/gitlab` endpoint |
| `src/redteam_forge/scheduler.py` | **Modify** — extend `_execute_run` and `trigger_now` for MR context, add severity gate + GitLab callbacks |
| `src/redteam_forge/db/connection.py` | **Modify** — add MR columns to `scheduled_runs` in `ensure_tables` |
| `src/redteam_forge/static/cicd_config.html` | **Modify** — show GitLab icon for MR-triggered runs in history table |
