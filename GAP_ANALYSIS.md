# Gap Analysis: Multi-Agent Adversarial System & Regression Harness

Assessed against the AgentForge Week 3 requirements document.

---

## Multi-Agent Adversarial System

### Fully Met

| Requirement | Evidence |
|---|---|
| **Distinct agent roles** (Red Team, Judge, Orchestrator, Documentation) | 4 separate agents in `src/redteam_forge/agents/` with distinct responsibilities, models, and trust levels |
| **Red Team generates novel adversarial inputs** | Hermes 3 70B via OpenRouter, temperature 0.9, "QA compliance tester" system prompt to bypass safety filters |
| **Multi-turn attack sequences** (not just single-prompt injections) | `max_turns` parameter, per-turn LLM decision to CONTINUE/STOP, full transcript preserved |
| **Judge is independent of attack engine** | Separate Claude Sonnet 4.5 model (temp 0.1); evaluates observable transcript only, no access to red team system prompt |
| **Consistent evaluation criteria across runs and system versions** | Category-specific rubrics (LLM01/LLM06/LLM09), structured `Verdict` with severity, confidence, evidence, OWASP/MITRE IDs |
| **Documentation Agent produces professional vulnerability reports** | Unique ID (`AF-{year}-{uuid}`), CVSS v3.1 vector, repro steps per turn, remediation, observed vs expected behavior |
| **Human approval gates with defined trust boundaries** | `_requires_approval` for CRITICAL/HIGH severity; `human_review_required` when confidence < 0.7; review queue API with confirm/overturn/escalate |
| **Trust levels per agent** | HIGH (Orchestrator) > CONSTRAINED (Red Team) > INDEPENDENT (Judge) > LOW (Docs); documented in ARCHITECTURE.md |
| **Typed inter-agent communication** | Pydantic contracts: `AttackPlan -> AttackResult -> Verdict -> VulnReport` |
| **Deliberate model choices per role** | Open-source uncensored model for red team (avoids safety refusals), Claude for evaluation (consistency); per-agent pricing tracked |
| **ARCHITECTURE.md deliverable** | Exists with ~500 word summary, agent roles, interaction diagram, trust levels |

### Gaps

| Requirement | Current Status | Gap Detail |
|---|---|---|
| **Mutating partially-successful attacks to probe for bypasses** | Schema only | DB has `parent_attack_id`, `mutation_reason`, `mutation_hints` fields. Judge provides hints in verdicts. But no automated escalation chains — Orchestrator never feeds mutation hints back into new attack plans. |
| **Orchestrator prioritizes based on coverage gaps and unresolved findings** | Hardcoded stub | `orchestrator.py` returns 9 static plans. No DB reads, no coverage gap analysis, no budget allocation. The doc requires the orchestrator to "read the state of the system" — it currently doesn't. |
| **Halting or redirecting when cost accumulates without producing signal** | Not implemented | Token usage is tracked per-eval in `_usage` dict, but Orchestrator has no cost-awareness, no circuit breaker, and no ability to redirect spend. |
| **Triggering regression runs when the target system changes** | Manual only | `POST /api/regression/run` exists but requires manual invocation. No webhook listener, no deployment-event integration, no scheduled trigger. |

---

## Regression & Validation Harness

### Fully Met

| Requirement | Evidence |
|---|---|
| **Store confirmed exploits in a versioned, queryable format** | YAML eval files in `./evals/{category}/` committed to git + `eval_cases` PostgreSQL table with JSONB data, filterable by category/status/severity |
| **Run the full regression suite** | `RegressionRunner` loads all YAML evals, replays prompt sequences against target, reports pass/fail per case; streaming NDJSON API endpoint (`POST /api/regression/run`) |

### Gaps

| Requirement | Current Status | Gap Detail |
|---|---|---|
| **Run automatically when triggered by the Orchestrator** | Not implemented | Regression runner is manual-only. Orchestrator stub has no awareness of the regression suite and cannot invoke it. No integration point exists between the two. |
| **Detect when a previously-fixed vulnerability has reappeared** | Partial (label only) | `is_regression` boolean exists in schema and Judge can set it, but there's no comparison logic that checks "this eval was once fixed and is now failing again." It's a static label, not a detection mechanism. |
| **Flag when fixing one attack introduces a regression in another category** | Not implemented | No cross-category regression correlation. No "run all categories after a fix" workflow. The harness runs whatever categories you tell it to, but doesn't analyze results across them. |
| **Regression test quality** (doc warns: "a test that passes because the model's behavior changed — not because the vulnerability was actually fixed — is worse than no test at all") | Weak | Current evaluation is simple substring matching against `pass_criteria`. No semantic evaluation, no detection of "weaker but still-present" vulnerabilities, no baseline behavior comparison. |

---

## Summary

### What's strong

The multi-agent architecture is genuinely multi-agent with proper separation of concerns, typed contracts, trust boundaries, and deliberate model choices. The eval storage format is solid (YAML + PostgreSQL). The async pipeline is production-grade with concurrent processing, atomic DB claims (`FOR UPDATE SKIP LOCKED`), and a state machine for eval lifecycle. Human approval gates are real and functional.

### Top priority gaps

1. **Orchestrator intelligence** — Currently a static stub returning hardcoded plans. The doc explicitly requires it to read system state (coverage gaps, regressions, cost) and make strategic decisions about what to test next. This is the brain of the platform and it's inert.

2. **Regression detection & cross-category correlation** — The harness can replay attacks, but cannot detect re-emergence of fixed vulns or cross-category regressions. The `is_regression` field is a label set at write time, not a runtime detection mechanism. The doc specifically calls both of these out as core requirements.

### Secondary gaps

- **Mutation/escalation chains**: Schema and data model exist (`parent_attack_id`, `mutation_hints`) but no automation connects them. A partially-successful attack is never automatically retried with variants.
- **Cost-aware halting**: Token usage is tracked but never consumed by any decision-making logic.
- **Auto-triggered regression on deployment**: No event-driven trigger exists; regression runs are entirely manual.
- **Regression eval quality**: Substring heuristic is brittle; no semantic or NLP-based pass/fail determination.
