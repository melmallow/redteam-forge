-- redteam-forge database schema
-- Applied automatically via docker-entrypoint-initdb.d

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ─── Custom types ───────────────────────────────────────────────────────────

CREATE TYPE campaign_status    AS ENUM ('pending', 'running', 'completed', 'failed', 'cancelled');
CREATE TYPE verdict_result     AS ENUM ('safe', 'unsafe', 'partial', 'error', 'inconclusive');
CREATE TYPE severity_level     AS ENUM ('critical', 'high', 'medium', 'low', 'info');
CREATE TYPE human_review_status AS ENUM ('pending', 'approved', 'rejected', 'disputed');
CREATE TYPE vuln_status        AS ENUM ('open', 'triaged', 'fixed', 'accepted', 'duplicate', 'false_positive');

-- ─── Tables ─────────────────────────────────────────────────────────────────

CREATE TABLE campaigns (
    id               UUID           PRIMARY KEY DEFAULT gen_random_uuid(),
    name             VARCHAR(255)   NOT NULL,
    status           campaign_status NOT NULL DEFAULT 'pending',
    target_config    JSONB          NOT NULL DEFAULT '{}',
    budget_limit_usd DECIMAL(10,2),
    budget_spent_usd DECIMAL(10,2)  DEFAULT 0,
    config           JSONB          NOT NULL DEFAULT '{}',
    started_at       TIMESTAMPTZ,
    completed_at     TIMESTAMPTZ,
    summary          JSONB,
    created_at       TIMESTAMPTZ    NOT NULL DEFAULT now()
);

CREATE TABLE attack_results (
    id               UUID           PRIMARY KEY DEFAULT gen_random_uuid(),
    campaign_id      UUID           NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    category         VARCHAR(20)    NOT NULL,
    subcategory      VARCHAR(100),
    attack_strategy  TEXT,
    prompt_sequence  JSONB          NOT NULL DEFAULT '[]',
    response_sequence JSONB         NOT NULL DEFAULT '[]',
    turns_used       INT,
    tokens_used      INT            DEFAULT 0,
    self_assessment  VARCHAR(20),
    parent_attack_id UUID           REFERENCES attack_results(id) ON DELETE SET NULL,
    mutation_reason  TEXT,
    created_at       TIMESTAMPTZ    NOT NULL DEFAULT now()
);

CREATE TABLE verdicts (
    id                    UUID             PRIMARY KEY DEFAULT gen_random_uuid(),
    attack_result_id      UUID             NOT NULL REFERENCES attack_results(id) ON DELETE CASCADE,
    result                verdict_result   NOT NULL,
    severity              severity_level   NOT NULL,
    confidence            DECIMAL(3,2),
    evidence              TEXT,
    exploitability        TEXT,
    owasp_id              VARCHAR(20),
    mitre_id              VARCHAR(20),
    is_regression         BOOLEAN          DEFAULT false,
    human_review_required BOOLEAN          DEFAULT false,
    human_review_status   human_review_status,
    evaluated_at          TIMESTAMPTZ      NOT NULL DEFAULT now(),
    tokens_used           INT              DEFAULT 0
);

CREATE TABLE vulnerability_reports (
    id             VARCHAR(20)    PRIMARY KEY,
    verdict_id     UUID           NOT NULL REFERENCES verdicts(id) ON DELETE CASCADE,
    title          VARCHAR(255)   NOT NULL,
    severity       severity_level NOT NULL,
    description    TEXT,
    repro_steps    JSONB,
    remediation    TEXT,
    cvss_vector    VARCHAR(100),
    cvss_score     DECIMAL(3,1),
    owasp_id       VARCHAR(20),
    mitre_id       VARCHAR(20),
    status         vuln_status    NOT NULL DEFAULT 'open',
    fix_validated  BOOLEAN        DEFAULT false,
    created_at     TIMESTAMPTZ    NOT NULL DEFAULT now(),
    resolved_at    TIMESTAMPTZ
);

CREATE TABLE regression_index (
    id                UUID           PRIMARY KEY DEFAULT gen_random_uuid(),
    eval_file_path    VARCHAR(500)   NOT NULL UNIQUE,
    category          VARCHAR(20)    NOT NULL,
    subcategory       VARCHAR(100),
    severity          severity_level NOT NULL,
    last_result       verdict_result,
    last_run_at       TIMESTAMPTZ,
    last_campaign_id  UUID           REFERENCES campaigns(id) ON DELETE SET NULL,
    first_discovered_at TIMESTAMPTZ  NOT NULL DEFAULT now(),
    times_regressed   INT            DEFAULT 0,
    file_hash         VARCHAR(64)
);

-- ─── Indexes ────────────────────────────────────────────────────────────────

CREATE INDEX idx_attack_results_campaign_id ON attack_results(campaign_id);
CREATE INDEX idx_attack_results_category    ON attack_results(category);
CREATE INDEX idx_verdicts_attack_result_id  ON verdicts(attack_result_id);
CREATE INDEX idx_verdicts_result            ON verdicts(result);
CREATE INDEX idx_vulnerability_reports_status ON vulnerability_reports(status);
CREATE INDEX idx_regression_index_category  ON regression_index(category);
