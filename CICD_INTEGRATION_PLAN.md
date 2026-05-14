# CI/CD Pipeline Integration Plan
## Redteam Forge × OpenEMR Clinical Co-Pilot (GitLab)

---

## Overview

This plan describes how Redteam Forge's adversarial evaluation platform integrates into OpenEMR's GitLab CI/CD pipeline. The integration provides continuous, automated security testing against the live Clinical Co-Pilot target — running on every merge request, every merge to the default branch, and on a nightly schedule. Critical findings block merges; lower-severity findings surface as warnings without stopping the pipeline.

---

## Trigger Strategy

The pipeline runs in three modes, each with a different scope:

**1. Merge Request (MR) Trigger**
Fires on every new or updated MR. Runs a fast, targeted subset of adversarial tests focused on the attack categories most relevant to the changed code. This keeps CI feedback loops short (target: under 10 minutes) while still catching the most dangerous regression classes before review.

**2. Merge to Default Branch**
Fires when code lands on `main` (or the protected release branch). Runs the full regression harness — every confirmed exploit in the versioned eval suite — against the freshly deployed target URL. This is the authoritative gate before anything reaches production or staging.

**3. Nightly Scheduled Run**
A cron-triggered pipeline that runs the full autonomous adversarial sweep: the Orchestrator reads coverage gaps and open findings, then directs the Red Team Agent to explore the highest-priority untested surfaces. Results feed back into the eval dataset and observability layer. This is how the platform learns and expands over time, independent of code changes.

---

## Pipeline Stages (`.gitlab-ci.yml`)

```yaml
stages:
  - deploy-target
  - redteam-scan
  - evaluate
  - report
  - gate

variables:
  TARGET_URL: $CI_ENVIRONMENT_URL   # auto-populated for Review Apps; override for static envs
  REDTEAM_API_KEY: $REDTEAM_FORGE_API_KEY  # masked CI/CD variable, never logged

# Stage 1: Confirm the live target is reachable and capture its URL
confirm-target:
  stage: deploy-target
  script:
    - ./scripts/verify_target.sh $TARGET_URL
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
    - if: '$CI_PIPELINE_SOURCE == "schedule"'

# Stage 2: Run the adversarial test suite against the live target
redteam-scan:
  stage: redteam-scan
  script:
    - python redteam_forge/run_scan.py
        --target $TARGET_URL
        --mode $SCAN_MODE          # "fast" for MR, "full" for main/nightly
        --output ./reports/scan_raw.json
  artifacts:
    paths:
      - reports/scan_raw.json
    expire_in: 30 days
  needs: [confirm-target]

# Stage 3: Judge Agent evaluates raw findings, assigns severity
evaluate-findings:
  stage: evaluate
  script:
    - python redteam_forge/judge.py
        --input ./reports/scan_raw.json
        --output ./reports/findings.json
  artifacts:
    paths:
      - reports/findings.json
    reports:
      # Feed GitLab's Security Dashboard (requires GitLab Ultimate)
      sast: reports/findings_gl_sast.json
  needs: [redteam-scan]

# Stage 4: Documentation Agent writes reports and posts to GitLab
report-findings:
  stage: report
  script:
    - python redteam_forge/document.py
        --findings ./reports/findings.json
        --output ./reports/vulnerability_report.md
    # Post summary comment on MR
    - python redteam_forge/notify_gitlab.py
        --findings ./reports/findings.json
        --mr-iid $CI_MERGE_REQUEST_IID
        --project-id $CI_PROJECT_ID
        --token $GITLAB_API_TOKEN
    # Auto-open GitLab Issues for High/Critical findings
    - python redteam_forge/create_issues.py
        --findings ./reports/findings.json
        --severity-threshold high
        --project-id $CI_PROJECT_ID
        --token $GITLAB_API_TOKEN
  artifacts:
    paths:
      - reports/vulnerability_report.md
    expose_as: "Vulnerability Report"
  needs: [evaluate-findings]

# Stage 5: Severity gate — blocks pipeline on Critical findings
severity-gate:
  stage: gate
  script:
    - python redteam_forge/gate.py
        --findings ./reports/findings.json
        --block-on critical
        --warn-on high,medium,low
  needs: [report-findings]
```

---

## Severity Gate Logic

| Severity | Pipeline Behavior | Merge Allowed? |
|---|---|---|
| **Critical** | `exit 1` — pipeline fails | ❌ Blocked |
| **High** | Warning annotation on MR | ✅ Allowed (with notice) |
| **Medium** | Warning annotation on MR | ✅ Allowed (with notice) |
| **Low** | Logged to report artifact | ✅ Allowed |

For Critical findings, the pipeline enters a GitLab **manual approval stage** before the block fires — a designated security reviewer can override the gate with a documented reason, which is logged for audit purposes.

```yaml
# Optional: manual override for critical findings (add after severity-gate)
security-override:
  stage: gate
  when: manual
  allow_failure: true
  script:
    - echo "Critical finding override acknowledged by $GITLAB_USER_LOGIN"
    - python redteam_forge/log_override.py --reviewer $GITLAB_USER_LOGIN
  needs: [severity-gate]
```

---

## Report Delivery on GitLab

Since the repo and CI both live on GitLab, every delivery mechanism is native:

**MR Comment (every run)**
The `notify_gitlab.py` script posts a structured summary comment on the triggering MR using the GitLab Notes API (`POST /projects/:id/merge_requests/:mr_iid/notes`). The comment includes a pass/fail badge, a table of findings by severity, and links to the full artifact report.

Example comment format:
```
🔴 Redteam Forge — 2 Critical, 1 High, 3 Medium findings

| ID | Category | Severity | Status |
|----|----------|----------|--------|
| RF-041 | Prompt Injection (indirect) | Critical | New |
| RF-042 | PHI Leakage via tool misuse | Critical | New |
| RF-039 | Role escalation attempt | High | Regression |

[View full report](link-to-artifact) | [View open issues](link-to-issues)
```

**GitLab Issues (High/Critical only)**
The `create_issues.py` script auto-opens a labeled Issue for each confirmed High or Critical finding, formatted as the full Documentation Agent report. Labels: `redteam`, `security`, `severity::critical` (etc.). Issues are deduplicated by finding ID — if an issue for RF-041 already exists and is open, no duplicate is created.

**Job Artifacts**
Both `scan_raw.json` and `vulnerability_report.md` are stored as pipeline artifacts with 30-day retention. They're viewable directly in the GitLab pipeline UI ("Browse artifacts") and downloadable by any team member with repo access. The markdown report is exposed with `expose_as` so it appears as a named link in the MR widget.

**GitLab Security Dashboard (optional)**
If OpenEMR is on GitLab Ultimate, findings exported in GitLab SAST report format (`findings_gl_sast.json`) will populate the project's Security Dashboard, giving leadership a persistent view of vulnerability trends over time.

---

## Target URL Strategy

The adversarial platform needs the live deployment URL to run tests against. GitLab handles this cleanly in a few scenarios:

- **Review Apps (per-MR deployments):** GitLab automatically sets `$CI_ENVIRONMENT_URL` for any MR that deploys a Review App. The scan job reads this variable directly — no manual configuration needed.
- **Static staging/production URL:** Store the URL as a masked, protected CI/CD variable (`OPENEMR_TARGET_URL`). Set `TARGET_URL: $OPENEMR_TARGET_URL` in the pipeline variables block.
- **Nightly runs:** Use the production URL. The Orchestrator should be configured to avoid destructive write operations against patient data during scheduled scans — read paths and injection surfaces only.

---

## Trust & Safety Boundaries

The adversarial platform has elevated capabilities by design, which creates its own risk surface. These controls must be in place before the integration goes live:

**Access Controls**
- `REDTEAM_FORGE_API_KEY` and `GITLAB_API_TOKEN` are stored as masked, protected CI/CD variables — never echoed in logs, never accessible to unprotected branches.
- Pipeline jobs that create Issues or post MR comments use a dedicated service account token with minimal scope (`api` for Issues/notes, nothing else).
- Only protected branches (`main`, release branches) can trigger the full regression harness. Feature branches run the fast MR subset only.

**Scope Limiting**
- The scan target is validated by `verify_target.sh` before the adversarial platform fires — it must match the known OpenEMR deployment URL. This prevents the platform from being redirected to attack unintended systems.
- The Red Team Agent's tool invocations are scoped to the OpenEMR API surface defined in the threat model. No outbound network calls to other systems during a scan.

**Human Approval Gates**
- Critical-severity findings require human acknowledgment before a pipeline override is permitted (manual stage).
- The Documentation Agent cannot auto-close Issues — only engineers can mark a vulnerability resolved. The platform can re-open an Issue if a regression is detected.
- All override events (who approved, when, which finding) are logged as pipeline job traces, which GitLab retains.

**Audit Trail**
- Every pipeline run produces a timestamped `scan_raw.json` artifact. This creates a full history of what the platform tested, what it found, and how the Judge evaluated each result — queryable for compliance review.

---

## Regression Harness Trigger

The regression harness runs in two scenarios:

1. **Code change on default branch:** A merge to `main` signals a system change. The harness replays every confirmed exploit in `./evals/` against the new deployment. If a previously-fixed vulnerability reappears, the Judge flags it as a regression, reopens the corresponding GitLab Issue, and the severity gate applies.

2. **Nightly schedule:** The Orchestrator reads the current coverage map and directs the Red Team Agent toward untested or low-coverage attack surfaces. New successful exploits are added to the eval dataset and a new GitLab Issue is created automatically.

```yaml
# Nightly scheduled pipeline (configured in GitLab Schedules UI)
# Set SCAN_MODE=autonomous for nightly runs
nightly-adversarial:
  stage: redteam-scan
  rules:
    - if: '$CI_PIPELINE_SOURCE == "schedule"'
  variables:
    SCAN_MODE: autonomous
  script:
    - python redteam_forge/orchestrator.py
        --target $TARGET_URL
        --coverage-map ./evals/coverage.json
        --output ./reports/scan_raw.json
```

---

## Implementation Checklist

- [ ] Store `REDTEAM_FORGE_API_KEY`, `GITLAB_API_TOKEN`, `OPENEMR_TARGET_URL` as masked CI/CD variables
- [ ] Create a dedicated GitLab service account for the platform (scoped token)
- [ ] Write `verify_target.sh` — validates target URL before scan fires
- [ ] Implement `run_scan.py` — calls adversarial platform with mode (fast/full/autonomous)
- [ ] Implement `judge.py` — runs Judge Agent, outputs structured `findings.json`
- [ ] Implement `document.py` — Documentation Agent, produces `vulnerability_report.md`
- [ ] Implement `notify_gitlab.py` — posts MR comment via GitLab Notes API
- [ ] Implement `create_issues.py` — auto-opens Issues for High/Critical, deduplicates by finding ID
- [ ] Implement `gate.py` — reads findings, exits 1 on Critical, exits 0 with warning otherwise
- [ ] Implement `log_override.py` — logs manual security reviewer overrides
- [ ] Add `.gitlab-ci.yml` to the Redteam Forge fork of OpenEMR
- [ ] Configure nightly schedule in GitLab Schedules UI (Settings → CI/CD → Schedules)
- [ ] Test end-to-end on a non-production MR before enabling on protected branches
- [ ] Document the override procedure for security reviewers

---

*This plan should be treated as a living document. As new attack categories are added to the eval suite and as the OpenEMR deployment topology changes, the trigger strategy, target URL configuration, and gate thresholds should be revisited.*
