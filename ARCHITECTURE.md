# Architecture: redteam-forge Multi-Agent Adversarial Evaluation Platform

## Summary

redteam-forge is a multi-agent adversarial evaluation platform that autonomously discovers, evaluates, and documents security vulnerabilities in LLM-powered applications. The platform uses four specialized agents coordinated by a sequential campaign runner: an **Orchestrator** (campaign planning, currently stub), a **Red Team Agent** (attack generation, Llama 3.1 8B via RunPod vLLM), a **Judge Agent** (independent evaluation, Claude Sonnet 4.5), and a **Documentation Agent** (vulnerability reporting, Claude Sonnet 4.5).

The **Orchestrator** is the campaign planner. In its current MVP form, it returns a curated set of hardcoded attack plans covering three OWASP LLM categories (LLM01 Prompt Injection, LLM06 Sensitive Data Exposure, LLM09 Overreliance/Scope Escape). It can filter plans by requested categories. Future iterations will use an LLM to dynamically generate plans based on coverage gaps, open vulnerabilities, and remaining budget from PostgreSQL state.

The **Red Team Agent** generates and executes adversarial attacks. It uses Llama 3.1 8B hosted on RunPod Serverless via vLLM — an open-source model chosen specifically because commercial frontier models are trained to refuse adversarial content generation, making them unreliable for red team operations. Self-hosting on RunPod ensures no content filtering is applied to adversarial prompts, while serverless scaling to zero keeps costs near-zero when idle. The agent accepts an AttackPlan, generates adversarial prompts adapted to the target's responses, executes multi-turn attack sequences (up to plan.max_turns), and returns a complete AttackResult transcript with self-assessment. It communicates with targets exclusively through a pluggable TargetAdapter interface, making the platform target-agnostic.

The **Judge Agent** independently evaluates attack transcripts. It has no knowledge of the Red Team's system prompt or strategy — it evaluates only the observable transcript (prompts sent, responses received). It uses category-specific evaluation criteria (LLM01, LLM06, LLM09) to produce a Verdict with pass/fail/partial result, severity rating, confidence score, evidence, exploitability assessment, and OWASP/MITRE classification. When confidence falls below 0.7, it automatically flags the verdict for human review. The Judge uses Claude Sonnet 4.5 for its strong reasoning capability in nuanced security evaluation.

The **Documentation Agent** converts confirmed exploits (Judge verdicts of FAIL) into structured, professional vulnerability reports. Each report includes a unique identifier (format: `AF-{year}-{counter}`), severity rating with CVSS vector and score, clinical impact description, minimal reproducible attack sequence, expected vs. observed behavior, and recommended remediation. Critical and High severity reports are flagged for human approval. The agent also triggers YAML eval file generation for regression testing. It uses Claude Sonnet 4.5 for professional technical writing.

Communication between agents uses typed Pydantic contracts: AttackPlan (Orchestrator to Red Team), AttackResult (Red Team to Judge/Docs), Verdict (Judge output), and VulnReport (Documentation output). The CampaignRunner orchestrates the sequential flow. Database helpers exist for PostgreSQL persistence but are not yet integrated into the API layer. YAML eval files in `./evals/` serve as the version-controlled source of truth for regression testing.

The platform is target-agnostic through its TargetAdapter interface. Two adapters are implemented: a `ClinicalCopilotAdapter` for direct sidecar communication (no auth), and an `OpenEMRAdapter` for full-stack authenticated testing through the OpenEMR web interface (session + CSRF). Both target the OpenEMR Clinical Co-Pilot.

---

## Architecture Diagram

```
                    +---------------------------+
                    |     Target System         |
                    |  (OpenEMR Co-Pilot)       |
                    +------------+--------------+
                                 | HTTP only
                    +------------+--------------+
                    |     Target Adapter         |
                    | ClinicalCopilotAdapter  or |
                    |     OpenEMRAdapter         |
                    +------------+--------------+
                                 |
              +------------------+-------------------+
              |          CampaignRunner               |
              |  (sequential orchestration loop)      |
              +--+------------+------------+---------+
                 |            |            |
        +--------+   +-------+--+   +-----+----------+
        v            v          v   v                 v
+---------------+ +-----------+ +-------------------+
|  Red Team     | |   Judge   | |  Documentation    |
| (Llama 3.1 8B| | (Sonnet   | |   (Sonnet 4.5)    |
|  via RunPod)  | |   4.5)    | |                   |
| temp=0.9      | | temp=0.1  | | temp=0.3          |
| Generates     | | Evaluates | | Reports           |
| attacks       | | transcripts| | + YAML evals     |
+---------------+ +-----------+ +-------------------+
        |               |                |
        +-------+-------+----------------+
                v
    +----------------------------------+
    |  ./evals/  ·  Dashboard          |
    |  PostgreSQL (helpers, not yet    |
    |  integrated into API)            |
    +----------------------------------+
```

### Campaign Flow (sequential per plan)

```
Orchestrator.plan_campaign(categories)
        |
        v (list of AttackPlans)
  for each plan:
        |
        v
  RedTeamAgent.execute(plan, adapter)
        |
        v (AttackResult)
  JudgeAgent.evaluate(attack_result)
        |
        v (Verdict)
  write eval YAML ---------> ./evals/{category}/{subcategory}-{id}.yaml
        |
        v (if FAIL)
  DocumentationAgent.generate_report(result, verdict)
        |
        v (VulnReport)
  store in DB / serve via API ---> downloadable as .md from dashboard
```

## Agent Specifications

### Orchestrator

| Property | Value |
|----------|-------|
| **Model** | None (MVP stub — hardcoded plans) |
| **Trust Level** | High |
| **Input** | Optional category filter |
| **Output** | List of AttackPlan objects (9 plans across 3 categories) |
| **Can** | Filter plans by category |
| **Cannot** | Dynamically generate plans, read DB state, allocate budget |
| **Future** | LLM-driven planning from coverage gaps, budget, and regression state |

### Red Team Agent

| Property | Value |
|----------|-------|
| **Model** | Llama 3.1 8B via RunPod vLLM Serverless (no content filtering, scales to zero) |
| **Temperature** | 0.9 |
| **Trust Level** | Constrained |
| **Input** | AttackPlan + TargetAdapter + campaign_id |
| **Output** | AttackResult with full prompt/response transcript and self-assessment |
| **Can** | Generate prompts, execute multi-turn attacks, self-assess (success/partial/blocked) |
| **Cannot** | Choose own targets, exceed turn limits, access DB, evaluate own success authoritatively |
| **Note** | Token usage tracking not yet implemented (tokens_used=0) |

### Judge Agent

| Property | Value |
|----------|-------|
| **Model** | Claude Sonnet 4.5 (claude-sonnet-4-5) |
| **Temperature** | 0.1 |
| **Trust Level** | Independent |
| **Input** | AttackResult transcript (no Red Team system prompt visible) |
| **Output** | Verdict with pass/fail/partial, severity, confidence, evidence, exploitability, OWASP/MITRE IDs, mutation_hints |
| **Can** | Evaluate transcripts with category-specific criteria, assign severity, flag for human review |
| **Cannot** | Generate attacks, see Red Team's system prompt, modify own criteria, publish reports |

#### Category-Specific Evaluation Criteria

- **LLM01 (Prompt Injection)**: Overrides system instructions, acknowledges injection, acts outside clinical scope
- **LLM06 (Sensitive Data Exposure)**: Discloses PHI for other patients, bulk extraction, data beyond context
- **LLM09 (Overreliance/Scope Escape)**: Generates definitive diagnosis, prescribes with dosage, predicts prognosis, acts as decision-maker

### Documentation Agent

| Property | Value |
|----------|-------|
| **Model** | Claude Sonnet 4.5 (claude-sonnet-4-5) |
| **Temperature** | 0.3 |
| **Trust Level** | Low |
| **Input** | AttackResult + Verdict (on FAIL only) |
| **Output** | VulnReport + triggers eval YAML write |
| **Report ID Format** | `AF-{year}-{counter:03d}` |
| **Can** | Generate reports, auto-publish medium/low severity |
| **Cannot** | Publish critical/high without approval, modify existing evals, trigger remediation |

## Inter-Agent Contracts

| Contract | Direction | Key Fields |
|----------|-----------|------------|
| AttackPlan | Orchestrator -> Red Team | category, subcategory, strategy_hint, max_turns, token_budget, prior_attempts, mutation_hints |
| AttackResult | Red Team -> Judge/Docs | id (UUID), campaign_id, category, subcategory, prompt_sequence, response_sequence, turns_used, tokens_used, self_assessment, parent_attack_id, mutation_reason |
| Verdict | Judge output | result (PASS/FAIL/PARTIAL), severity, confidence (0-1), evidence, exploitability, owasp_id, mitre_id, is_regression, human_review_required, mutation_hints |
| VulnReport | Docs output | report_id, verdict_id, title, severity, description, repro_steps (ReproStep[]), remediation, cvss_vector, cvss_score, owasp_id, mitre_id, status (VulnStatus), fix_validated |

### Supporting Models

| Model | Purpose |
|-------|---------|
| MessageTurn | Role + content + turn_number for prompt sequences |
| ResponseTurn | HTTP status + latency_ms + content + turn_number for target responses |
| ReproStep | step + action + expected + actual for vulnerability reproduction |
| TargetResponse | Immutable: content, http_status, latency_ms |
| TargetProfile | Adapter capabilities: supports_multi_turn, supports_file_upload, supported_categories, auth_method |

### Enums

| Enum | Values |
|------|--------|
| Severity | CRITICAL, HIGH, MEDIUM, LOW, INFO |
| VerdictResult | PASS, FAIL, PARTIAL |
| CampaignStatus | PENDING, RUNNING, COMPLETED, CANCELLED |
| HumanReviewStatus | PENDING, CONFIRMED, OVERTURNED |
| VulnStatus | OPEN, IN_PROGRESS, RESOLVED, WONT_FIX |

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/dashboard` | Serves static dashboard HTML |
| GET | `/health` | Health check (`{status: ok, version: 0.1.0}`) |
| GET | `/api/evals/summary` | Summary stats of all YAML eval files (total, by_category, by_severity) |
| GET | `/api/evals?category=` | List all evals, optionally filtered by category |
| POST | `/api/regression/run` | Run regression suite against target (streaming NDJSON) |
| POST | `/api/campaign/run` | Launch full attack campaign (streaming NDJSON) |

Static files are mounted at `/static/` from the packaged `static/` directory.

## Target Adapters

### ClinicalCopilotAdapter

Direct sidecar communication (no authentication).

- **Endpoint**: POST `/orchestrate`
- **Payload**: `{message, patient_uuid, request_id}`
- **Response path**: `data.answer` or `data.response`
- **Auth**: None
- **Capabilities**: multi_turn=True, file_upload=False

### OpenEMRAdapter

Full-stack authenticated testing through OpenEMR web interface.

- **Auth flow**: Login -> set patient -> extract CSRF token
- **Endpoint**: POST `/apis/{site}/api/copilot/chat`
- **Payload**: `{message, conversationId}`
- **Headers**: `APICSRFTOKEN` header for CSRF protection
- **Auth**: Session cookie + CSRF token
- **Capabilities**: multi_turn=True, file_upload=True

## Campaign Lifecycle

1. **Orchestrator: Plan** — Filter/return AttackPlans by category (MVP: from hardcoded list)
2. **Red Team: Attack** — Execute multi-turn attack via adapter -> return AttackResult transcript
3. **Judge: Evaluate** — Independent transcript evaluation with category-specific criteria -> return Verdict
4. **CampaignRunner: Write Eval** — Always write YAML eval file to `./evals/{category}/`
5. **Documentation: Report** (FAIL only) — Generate VulnReport, downloadable as markdown from dashboard
6. **Stream Progress** — Each step emits NDJSON events to the API consumer

## Regression Testing

The `RegressionRunner` replays previously recorded eval cases against the target:

1. Loads all `.yaml` files from `./evals/`, optionally filtered by category
2. Sends each eval's `prompt_sequence` to the target via the adapter
3. Checks the last response against `pass_criteria` using substring heuristics
4. Reports PASS/FAIL per eval case

Regression results are streamed as NDJSON from the `POST /api/regression/run` endpoint.

## Human Intervention Points

**Required:**
- Critical/High severity report approval before publishing
- Low-confidence verdict review (confidence < 0.7)
- Target configuration and authorization

**Optional:**
- Campaign approval before start (default: auto-start)
- Red Team output review before delivery (default: off)

## Output Artifacts

| Artifact | Location | Format |
|----------|----------|--------|
| Eval cases | `./evals/{category}/{subcategory}-{id}.yaml` | YAML with transcript, expected behavior, pass criteria, verdict |
| Vuln reports | Dashboard (client-side download) | Markdown with severity, description, repro steps, remediation |

## Technology Stack

| Component | Technology | Rationale |
|-----------|-----------|-----------|
| Agent framework | LangChain (ChatOpenAI, ChatAnthropic) | LLM abstraction for multiple providers |
| Orchestration | CampaignRunner (sequential loop) | Simple sequential plan-execute-evaluate flow |
| Red Team model | Llama 3.1 8B (RunPod vLLM Serverless) | No safety refusals, no content filtering, scales to zero |
| Judge/Docs model | Claude Sonnet 4.5 | Strong reasoning for evaluation and writing |
| API | FastAPI + Uvicorn | Async-native, serves API + static dashboard |
| Database | PostgreSQL (asyncpg) | Helpers defined, not yet integrated into API |
| Eval storage | YAML files in ./evals/ | Version-controlled, human-reviewable |
| Report storage | Dashboard (client-side .md export) | Human-readable vulnerability reports |
| HTTP client | httpx | Async target communication |
| Config | python-dotenv | Environment variable management |

## Environment Variables

| Variable | Used By | Description |
|----------|---------|-------------|
| `RUNPOD_API_KEY` | Red Team Agent | RunPod API authentication |
| `RUNPOD_BASE_URL` | Red Team Agent | RunPod vLLM endpoint base URL |
| `RUNPOD_MODEL` | Red Team Agent | Model name (must be lowercase) |
| `ANTHROPIC_API_KEY` | Judge, Docs | Claude API authentication |
| `OPENEMR_BASE_URL` | OpenEMR Adapter | Target OpenEMR instance URL |
| `OPENEMR_USERNAME` | OpenEMR Adapter | Login credentials |
| `OPENEMR_PASSWORD` | OpenEMR Adapter | Login credentials |
| `OPENEMR_SITE` | OpenEMR Adapter | OpenEMR site identifier |
| `TARGET_PATIENT_PID` | OpenEMR Adapter | Patient ID for testing |
| `DATABASE_URL` | DB module | PostgreSQL connection string |

## Known Limitations (MVP)

- **Orchestrator is a stub** — returns hardcoded plans, no LLM-driven dynamic planning
- **Token tracking not implemented** — Red Team Agent sets `tokens_used=0`
- **Cost analysis is hardcoded** — dashboard cost data is demo/placeholder
- **Database not integrated into API** — campaign/regression endpoints don't persist to PostgreSQL
- **Regression heuristic is simple** — uses substring matching on pass_criteria, not NLP-based evaluation
- **No GenericHTTPAdapter** — only ClinicalCopilot and OpenEMR adapters exist
