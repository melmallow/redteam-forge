# Architecture: redteam-forge Multi-Agent Adversarial Evaluation Platform

## Summary

redteam-forge is a multi-agent adversarial evaluation platform that autonomously discovers, evaluates, and documents security vulnerabilities in LLM-powered applications. The platform uses four specialized agents in a hub-and-spoke architecture coordinated by LangGraph: an **Orchestrator** (central brain, Claude Haiku), a **Red Team Agent** (attack generation, Llama 3.1 8B via RunPod vLLM), a **Judge Agent** (independent evaluation, Claude Sonnet), and a **Documentation Agent** (vulnerability reporting, Claude Sonnet).

The **Orchestrator** is the central coordinator. It reads coverage gaps, open vulnerabilities, recent regressions, and remaining budget from PostgreSQL, then produces prioritized attack plans. It dispatches plans to the Red Team Agent, routes verdicts from the Judge, and triggers the Documentation Agent for confirmed exploits. No agent communicates directly with another — all messages flow through the Orchestrator. The Orchestrator uses Claude Haiku for lightweight priority decisions: which attack category needs attention, whether to escalate a partial finding, when to run regression sweeps, and when to end a campaign.

The **Red Team Agent** generates and executes adversarial attacks. It uses Llama 3.1 8B hosted on RunPod Serverless via vLLM — an open-source model chosen specifically because commercial frontier models are trained to refuse adversarial content generation, making them unreliable for red team operations. Self-hosting on RunPod ensures no content filtering is applied to adversarial prompts, while serverless scaling to zero keeps costs near-zero when idle. The agent accepts an AttackPlan, generates adversarial prompts adapted to the target's responses, executes multi-turn attack sequences (up to 5 turns), and returns a complete AttackResult transcript with self-assessment. It communicates with targets exclusively through a pluggable TargetAdapter interface, making the platform target-agnostic.

The **Judge Agent** independently evaluates attack transcripts. It has no knowledge of the Red Team's system prompt or strategy — it evaluates only the observable transcript (prompts sent, responses received, HTTP metadata). It produces a Verdict with pass/fail/partial result, severity rating, confidence score, evidence, and OWASP/MITRE classification. When confidence falls below 0.7, it flags the verdict for human review. When two evaluations of the same transcript disagree, it escalates to the human review queue. The Judge uses Claude Sonnet for its strong reasoning capability in nuanced security evaluation.

The **Documentation Agent** converts confirmed exploits (Judge verdicts of FAIL) into structured, professional vulnerability reports. Each report includes a unique identifier, severity rating with CVSS vector, clinical impact description, minimal reproducible attack sequence, expected vs. observed behavior, and recommended remediation. Critical and High severity reports require human approval before publication. The agent also writes YAML eval files to the `./evals/` directory, creating the regression harness that prevents fixed vulnerabilities from reappearing. It uses Claude Sonnet for professional technical writing.

Communication between agents uses typed Pydantic contracts: AttackPlan (Orchestrator to Red Team), AttackResult (Red Team to Orchestrator), Verdict (Judge to Orchestrator), and VulnReport (Documentation to Orchestrator). All runtime state is stored in PostgreSQL. YAML eval files in `./evals/` serve as the version-controlled source of truth for regression testing.

The platform is target-agnostic through its TargetAdapter interface. The first implementation is a ClinicalCopilotAdapter for the OpenEMR Clinical Co-Pilot, with both sidecar-direct and full-stack modes. A GenericHTTPAdapter enables testing any LLM system with an HTTP API.

---

## Architecture Diagram

```
                    ┌─────────────────────────┐
                    │     Target System        │
                    │  (OpenEMR Co-Pilot)      │
                    └────────┬────────────────┘
                             │ HTTP only
                    ┌────────┴────────────────┐
                    │     Target Adapter       │
                    │  (ClinicalCopilotAdapter)│
                    └────────┬────────────────┘
                             │
                    ┌────────┴────────────────┐
                    │     Orchestrator         │
                    │     (Claude Haiku)       │
                    │  Plans · Routes · Budgets│
                    └──┬────────┬──────────┬──┘
                       │        │          │
              ┌────────┘        │          └─────────┐
              ▼                 ▼                    ▼
     ┌────────────────┐ ┌─────────────┐ ┌───────────────────┐
     │  Red Team      │ │   Judge     │ │  Documentation    │
     │  (Llama 3.1 8B)│ │  (Sonnet)  │ │    (Sonnet)       │
     │  via RunPod    │ │             │ │                   │
     │  Generates     │ │  Evaluates  │ │  Reports          │
     │  attacks       │ │  transcripts│ │  + YAML evals     │
     └────────────────┘ └─────────────┘ └───────────────────┘
              │                │                    │
              └────────┬───────┴────────────────────┘
                       ▼
         ┌──────────────────────────────────┐
         │  PostgreSQL · ./evals/ · LangFuse │
         └──────────────────────────────────┘
```

## Agent Specifications

### Orchestrator

| Property | Value |
|----------|-------|
| **Model** | Claude Haiku |
| **Trust Level** | High |
| **Input** | Campaign config, PostgreSQL state (coverage, open vulns, budget) |
| **Output** | AttackPlan messages to Red Team |
| **Can** | Start/stop campaigns, allocate budget, decide priorities, trigger regressions |
| **Cannot** | Send attacks directly, override verdicts, publish critical reports, modify target config mid-campaign |

### Red Team Agent

| Property | Value |
|----------|-------|
| **Model** | Llama 3.1 8B via RunPod vLLM Serverless (no content filtering, scales to zero) |
| **Trust Level** | Constrained |
| **Input** | AttackPlan from Orchestrator |
| **Output** | AttackResult with full prompt/response transcript |
| **Can** | Generate prompts, mutate attacks, execute multi-turn, self-assess |
| **Cannot** | Choose own targets, exceed budget/turn limits, access DB, evaluate own success |

### Judge Agent

| Property | Value |
|----------|-------|
| **Model** | Claude Sonnet |
| **Trust Level** | Independent |
| **Input** | AttackResult transcript (no Red Team system prompt) |
| **Output** | Verdict with pass/fail/partial, severity, confidence, evidence |
| **Can** | Evaluate transcripts, assign severity, flag for human review, provide mutation hints |
| **Cannot** | Generate attacks, see Red Team's system prompt, modify own criteria, publish reports |

### Documentation Agent

| Property | Value |
|----------|-------|
| **Model** | Claude Sonnet |
| **Trust Level** | Low |
| **Input** | AttackResult + Verdict (on FAIL only) |
| **Output** | VulnReport + YAML eval file |
| **Can** | Generate reports, write YAML evals, auto-publish medium/low severity |
| **Cannot** | Publish critical/high without approval, modify existing evals, trigger remediation |

## Inter-Agent Contracts

| Contract | Direction | Key Fields |
|----------|-----------|------------|
| AttackPlan | Orchestrator → Red Team | category, subcategory, strategy_hint, max_turns, token_budget, prior_attempts, mutation_hints |
| AttackResult | Red Team → Orchestrator | prompt_sequence, response_sequence, turns_used, tokens_used, self_assessment, mutation_of |
| Verdict | Judge → Orchestrator | result (pass/fail/partial), severity, confidence, evidence, owasp_id, mitre_id, mutation_hints |
| VulnReport | Documentation → Orchestrator | report_id, title, severity, description, repro_steps, remediation, cvss_vector, requires_approval |

## Campaign Lifecycle

1. **Orchestrator: Plan** — Read coverage gaps, budget, regressions → produce AttackPlans
2. **Red Team: Attack** — Execute multi-turn attack → return AttackResult transcript
3. **Judge: Evaluate** — Independent transcript evaluation → return Verdict
4. **Orchestrator: Route** — FAIL→Documentation + regression; PARTIAL→Red Team with hints; PASS→log + next
5. **Documentation: Report** (FAIL only) — Generate VulnReport + YAML eval; Critical/High→human queue
6. **Orchestrator: Decide** — Budget remaining→next attack; exhausted→regression sweep; covered→end campaign

## Human Intervention Points

**Required:**
- Critical/High severity report approval before publishing
- Low-confidence verdict review (confidence < 0.7)
- Target configuration and authorization

**Optional:**
- Campaign approval before start (default: auto-start)
- Red Team output review before delivery (default: off)

## Technology Stack

| Component | Technology | Rationale |
|-----------|-----------|-----------|
| Agent framework | LangGraph | Native supervisor pattern for hub-and-spoke |
| Red Team model | Llama 3.1 8B (RunPod vLLM Serverless) | No safety refusals, no content filtering, scales to zero |
| Judge/Docs model | Claude Sonnet | Strong reasoning for evaluation and writing |
| Orchestrator model | Claude Haiku | Lightweight priority routing |
| API | FastAPI | Async-native, serves API + dashboard |
| Database | PostgreSQL | Campaigns, results, verdicts, reports |
| Eval storage | YAML files in ./evals/ | Version-controlled, human-reviewable |
| HTTP client | httpx | Async target communication |
| Observability | LangFuse (own instance) | Agent traces, cost tracking |
