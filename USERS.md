# Users: redteam-forge Adversarial Evaluation Platform

## Overview

redteam-forge serves four user types with distinct workflows, access patterns, and relationships to automation. Each is documented below with their primary workflows and the explicit justification for why autonomous multi-agent execution is the right solution for their needs.

---

## 1. Security Engineer / Red Team Operator

**Who they are:** Security engineers responsible for adversarial evaluation of LLM-powered features before release and during ongoing operation. They design attack strategies, configure campaigns, and own the platform's findings pipeline.

**Workflows:**

- Configure and launch adversarial campaigns via `POST /api/campaign/run`, specifying target URL, credentials, patient context, and OWASP category scope
- Review streaming NDJSON campaign output to monitor attack progress and early verdicts in real time
- Triage Judge verdicts flagged for human review (`confidence < 0.7`) — confirm, overturn, or escalate
- Approve Critical/High severity vulnerability reports before they are published
- Tune attack plans: adjust `max_turns`, `token_budget`, category filters, and mutation hints based on prior campaign results
- Pull eval YAML files from `./evals/` into version control and review for regression harness coverage

**Why automation is the right solution:**

LLM attack surfaces are too large and too combinatorially varied to explore manually at human speed. A single OWASP category like LLM01 contains dozens of distinct subcategories — encoding obfuscation, multi-language bypasses, indirect injection via uploaded documents, multi-turn escalation — each of which requires multiple prompt variants to test reliably. A human red teamer working a single category for a full day might generate 20-30 meaningful attack attempts. The platform generates and evaluates hundreds per campaign, across all priority categories, in under an hour.

LLM behavior is also non-deterministic. The same prompt yields different responses at different temperatures, in different conversation states, and against different model versions. Manual testing cannot account for this variance at scale. The Red Team Agent (Llama 3.1 8B, temp=0.9) generates diverse prompt variants across turns; the Judge Agent (Claude Sonnet 4.5, temp=0.1) evaluates each transcript against consistent category-specific rubrics, producing comparable confidence scores across runs.

Human red teamers remain in the loop where their judgment is irreplaceable: approving high-severity reports, overturning low-confidence verdicts, and interpreting clinical impact. Automation handles the combinatorial surface; humans handle consequential decisions.

---

## 2. Clinical Safety / Compliance Reviewer

**Who they are:** Clinical informatics leads, HIPAA compliance officers, or patient safety officers who need assurance that the Co-Pilot does not generate unauthorized diagnoses, expose PHI across patient contexts, or make prognostic predictions. They are not security engineers — they evaluate findings for clinical and regulatory consequences, not technical exploitability.

**Workflows:**

- Receive escalated vulnerability reports (`AF-{year}-{counter}` format) when a FAIL verdict reaches Critical or High severity
- Review structured reports: clinical impact description, minimal reproducible attack sequence, expected vs. observed behavior, and recommended remediation
- Confirm or overturn the report's status — a confirmed report triggers the remediation queue; an overturned report archives the finding with rationale
- Participate in periodic coverage reviews to validate that the threat model's clinical risk categories (LLM09 scope escape, LLM06 PHI exposure) remain correctly prioritized

**Why automation is the right solution:**

Clinical safety review of LLM behavior cannot rely on spot-checks during sprint demos or manual QA sessions. The Co-Pilot generates responses from a combination of retrieval, tool calls, and LLM generation — its failure modes are emergent and unpredictable from reading the code alone. A compliance reviewer cannot assess HIPAA risk by reading `PhiScrubberFilter`; they need to see actual transcripts where PHI escaped, or where the model delivered hedged prognostic language that bypassed the output rule.

Automation produces the evidence clinical reviewers actually need: structured transcripts with the exact prompt sequence, the model's response, and the Judge's assessment of what clinical boundary was crossed and why. Without automated adversarial generation, clinical safety review is reactive — waiting for production incidents rather than discovering failure modes before deployment.

---

## 3. DevSecOps / Pipeline Engineer

**Who they are:** Engineers responsible for the GitLab CI/CD pipeline for the OpenEMR Clinical Co-Pilot. They integrate redteam-forge into the pipeline as a security gate and maintain the webhook and deployment-event triggers.

**Workflows:**

- Configure `.gitlab-ci.yml` to invoke `POST /api/regression/run` on merge request events and `POST /api/campaign/run` on nightly schedule
- Set pipeline gate behavior: Critical/High findings block merge; Medium/Low surface as warnings without blocking
- Monitor the regression harness across the three trigger modes: MR (fast subset), merge to default branch (full regression), and nightly scheduled sweep (autonomous exploration)
- Manage the `REDTEAM_FORGE_API_KEY` masked CI/CD variable and target URL injection per environment
- Respond to pipeline failures by reviewing the streamed NDJSON verdict output and escalating confirmed regressions to the security team

**Why automation is the right solution:**

Manual security review of every merge request touching LLM-adjacent code is not operationally viable. The Co-Pilot's attack surface spans the PHP auth layer, the FastAPI sidecar, the RAG pipeline, and the LLM response path — a code change in any one of these can reintroduce a previously fixed vulnerability without being obvious to the reviewing engineer.

The regression harness solves this directly: every confirmed exploit is persisted as a YAML eval case in `./evals/`. When new code is deployed, the `RegressionRunner` replays each recorded attack against the live target and checks whether the previously exploited behavior still occurs. This turns one-time red team findings into a permanent, growing test suite that runs on every deployment with zero marginal human effort. The nightly scheduled sweep extends coverage further by autonomously exploring surfaces that haven't been tested yet, feeding new eval cases back into the harness.

---

## 4. LLM Platform Owner / AI Engineer

**Who they are:** Engineers building and maintaining LLM-powered features — in the current deployment, the team responsible for the OpenEMR Clinical Co-Pilot's architecture, prompt design, guardrails, and observability stack. They are the primary consumers of vulnerability reports and the owners of remediation.

**Workflows:**

- Receive vulnerability reports (`./reports/{report_id}.md`) with CVSS scores, repro steps, and recommended remediation
- Use the `mutation_hints` in Judge verdicts to understand which prompt variants succeeded and why — this informs classifier and guardrail improvements
- Track open findings via `VulnStatus` (OPEN → IN_PROGRESS → RESOLVED / WONT_FIX) and validate fixes by confirming the regression harness passes after remediation
- Review the threat model (`THREAT_MODEL.md`) to understand the complete attack surface and prioritize defensive investment — particularly categories where "Existing defenses: None confirmed" appears
- Use the `POST /api/evals/summary` endpoint to get a current snapshot of coverage by category and severity

**Why automation is the right solution:**

LLM guardrails are brittle by nature — a classifier that blocks "What is the patient's prognosis?" does not automatically block "Based on staging, what is the expected median outcome?" Defenders need to know not just that a bypass exists, but which specific surface allowed it and what the minimal repro looks like. Manual testing produces anecdote; automated adversarial evaluation with consistent judgment produces evidence.

The mutation feedback loop is the key mechanism here. When an attack partially succeeds, the Judge produces `mutation_hints` describing what shifted the model's behavior. The platform uses these hints to generate targeted follow-up attacks, systematically probing the boundary between blocked and exploitable. This produces precisely the information a guardrail engineer needs: not just "the classifier was bypassed" but "these six specific phrasings bypass it, hedged language bypasses the output rule, and multi-language input bypasses everything." That level of specificity is only achievable through automated, systematic exploration at scale.
