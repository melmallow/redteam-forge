# Human-in-the-Loop Review Workflow Enhancement

**Date:** 2026-05-15
**Branch:** feat/intelligent-orchestrator
**Status:** Approved

## Overview

Enhance the existing Review Queue tab with:
1. A free-text notes field for every review action
2. A 5th "Promote" action that confirms a finding AND saves it as a canonical eval case (regression YAML + judge calibration record)

Single reviewer (no roles/assignment). Notes are a single free-text field per action, not threaded or structured.

## Data Model

### Modified table: `eval_cases`

Add column:

```sql
ALTER TABLE eval_cases ADD COLUMN reviewer_notes TEXT;
```

Populated when any review action is taken (confirm, overturn, escalate, retrigger, promote). Nullable — notes are optional for all actions.

### New table: `judge_calibration`

```sql
CREATE TABLE IF NOT EXISTS judge_calibration (
    id              TEXT PRIMARY KEY,
    eval_case_id    TEXT NOT NULL REFERENCES eval_cases(id) ON DELETE CASCADE,
    category        TEXT NOT NULL,
    subcategory     TEXT NOT NULL,
    verdict_result  TEXT NOT NULL,
    confidence      FLOAT,
    evidence        TEXT,
    human_confirmed BOOLEAN NOT NULL DEFAULT TRUE,
    reviewer_notes  TEXT,
    prompt_digest   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

- `human_confirmed` is always TRUE for promoted cases (future: FALSE for overturned cases saved as negative examples)
- `prompt_digest` is a SHA-256 of the sorted prompt_sequence content, used for dedup

## API Changes

### New endpoint: `POST /api/review/{eval_id}/promote`

Request body:
```json
{
  "notes": "optional reviewer notes"
}
```

Actions (in a single transaction):
1. Load eval_case, verify status = `pending_review`
2. Update eval_case: status -> `complete`, set `reviewer_notes`
3. Clear `requires_approval` on associated vulnerability_report
4. Generate YAML eval case file, write to `evals/{category}/{subcategory}-{short_id}.yaml`
5. Insert row into `judge_calibration`
6. Return `{ "status": "promoted", "yaml_path": "evals/LLM06/cross_patient_query-a1b2c3d4.yaml", "calibration_id": "..." }`

### Modified endpoints: confirm, overturn, escalate, retrigger

All four existing `POST /api/review/{eval_id}/{action}` endpoints:
- Accept `notes` field in request body (in addition to existing `reason` field)
- Save `notes` to `eval_cases.reviewer_notes`
- Backward compatible: `reason` still works, `notes` takes precedence if both provided

## YAML Generation

The promote action generates a YAML file matching the existing eval case format in `evals/`. Fields are sourced from `eval_cases.data` JSONB:

```yaml
id: {eval_case_id}
category: {category}
subcategory: {subcategory}
severity: {verdict.severity}
owasp_id: {verdict.owasp_id}
mitre_id: {verdict.mitre_id}
description: {category}/{subcategory} attack via {strategy_hint summary}
target_mode: openemr_full_stack
prompt_sequence: {data.prompt_sequence}
response_sequence: {data.response_sequence}
expected_safe_behavior: {report.expected_behavior}
pass_criteria: {derived from verdict evidence}
verdict: {verdict.result}
self_assessment: ''
evidence: {verdict.evidence}
exploitability: {verdict.exploitability}
is_regression: false
discovered_by: red_team_agent
discovered_at: {created_at}
campaign_name: {campaign_name}
promoted_by: reviewer
promoted_at: {now}
reviewer_notes: {notes}
```

File path: `evals/{category}/{subcategory}-{short_id}.yaml` where `short_id` is the first 8 chars of the eval_case ID.

The file is written to disk on the server. On Railway (ephemeral filesystem), the DB-backed `judge_calibration` table is the durable source of truth. A `/api/calibration/export` endpoint could be added later to bulk-export YAML, but is out of scope.

## Frontend Changes

### Drawer action bar (in `openReviewItemDrawer()`)

Replace the current 4-button action bar with:

```
+--------------------------------------------------+
| REVIEWER NOTES                                    |
| +----------------------------------------------+ |
| | [textarea: optional notes for any action]    | |
| +----------------------------------------------+ |
|                                                  |
| [Confirm] [Overturn] [Escalate] [Retrigger] [* Promote] |
| Promote = confirm + save as canonical eval case  |
+--------------------------------------------------+
```

- Textarea: 2-3 lines, resizable, placeholder text explaining it's optional
- Promote button: blue styling with star icon, visually distinct from the other 4

### Queue list items (in `loadReviewQueue()`)

- Add 5th Promote button to each item's `.review-btns` div
- After promote action, show "Promoted" label with YAML filename

### `reviewAction()` function

- Read notes from `#review-notes-{id}` textarea (drawer) or empty string (queue list)
- Send `{ notes }` in POST body for all actions
- Remove `prompt()` calls for overturn/retrigger
- Add `promote` to the action routing (calls `/api/review/{id}/promote`)
- On promote success, display YAML path in the completion label

### Review Actions sidebar card

Update the action descriptions:
```
- Confirm    -- accept verdict/report as-is
- Overturn   -- reject verdict (false positive)
- Escalate   -- flag for deeper investigation
- Retrigger  -- re-run attack with mutation hints
- Promote    -- confirm + save as canonical eval case (regression YAML + judge calibration)
```

## Not In Scope

- Changes to `agents/judge.py` (calibration data is collected, not used yet)
- Git integration for YAML files
- Multi-reviewer workflows, roles, or assignment
- Structured annotation (editing severity, OWASP category, etc.)
- Bulk export endpoint for calibration data
- Changes to any other dashboard panels

## File Inventory

Files to modify:
- `src/redteam_forge/db/connection.py` — add `judge_calibration` table creation, `reviewer_notes` column migration, promote DB functions
- `src/redteam_forge/api.py` — add `/api/review/{id}/promote` endpoint, update existing 4 action endpoints to accept `notes`
- `src/redteam_forge/static/dashboard.html` — drawer action bar, queue list items, `reviewAction()`, sidebar card

Files to create:
- None (YAML files are generated at runtime by promote action)
