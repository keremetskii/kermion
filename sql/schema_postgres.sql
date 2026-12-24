-- =============================================================================
-- Kermion Dual-Graph CTI Schema — PostgreSQL 16 (Single-DB Architecture)
-- Inspired by ARTEX Dual-Graph (Asset + Exploration + Anchors) adapted for
-- STIX 2.1 bi-temporal CTI, immutable SHA-256 receipts, ACH, Pivot Hygiene,
-- and a tamper-evident hash-chained audit ledger.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- -----------------------------------------------------------------------------
-- 1. THREAT REALITY GRAPH (Global, Deterministically Deduplicated World State)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS entities (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entity_type         TEXT NOT NULL,          -- ip, domain, url, sha256, asn, cert, cve, telegram_bot, attack_pattern, campaign, intrusion_set
    canonical_value     TEXT NOT NULL,          -- backend-normalized unique key (lowercased domain, canonical IP, uppercase CVE)
    display_label       TEXT NOT NULL,
    stix_id             TEXT,                   -- deterministic STIX 2.1 identifier if applicable
    tlp_level           TEXT NOT NULL DEFAULT 'CLEAR',
    pivot_quality_score SMALLINT DEFAULT 100 CHECK (pivot_quality_score BETWEEN 0 AND 100),
    hygiene_status      TEXT NOT NULL DEFAULT 'allow', -- allow, reroute, block
    hygiene_reason      TEXT,
    attributes          JSONB NOT NULL DEFAULT '{}'::jsonb,
    valid_from          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    valid_to            TIMESTAMPTZ,
    first_observed_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_observed_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (entity_type, canonical_value)
);

CREATE INDEX IF NOT EXISTS idx_entities_type ON entities (entity_type);
CREATE INDEX IF NOT EXISTS idx_entities_attrs_gin ON entities USING GIN (attributes);

CREATE TABLE IF NOT EXISTS relationships (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_entity_id    UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    target_entity_id    UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    rel_type            TEXT NOT NULL,          -- resolves_to, uses_cert, hosted_on_asn, communicates_with, exploits, possible_alias_of, etc.
    confidence          SMALLINT NOT NULL DEFAULT 50 CHECK (confidence BETWEEN 0 AND 100),
    admiralty_grade     TEXT NOT NULL DEFAULT 'F6',
    evidence_receipt_id UUID,                   -- mandatory provenance anchor ("No Receipt, No Claim")
    campaign_note       TEXT,                   -- preserves campaign-specific procedure nuance on dedup
    attributes          JSONB NOT NULL DEFAULT '{}'::jsonb,
    valid_from          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    valid_to            TIMESTAMPTZ,
    observed_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (source_entity_id, target_entity_id, rel_type, evidence_receipt_id)
);

CREATE INDEX IF NOT EXISTS idx_rel_source ON relationships (source_entity_id);
CREATE INDEX IF NOT EXISTS idx_rel_target ON relationships (target_entity_id);

-- -----------------------------------------------------------------------------
-- 2. IMMUTABLE EVIDENCE RECEIPTS ("No Receipt, No Claim" + Anti-Circular Lineage)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS evidence_receipts (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id    UUID NOT NULL,
    source_name         TEXT NOT NULL,          -- e.g., shodan_internetdb, crt_sh, rdap, ripestat, local_report
    source_reliability  CHAR(1) NOT NULL DEFAULT 'F' CHECK (source_reliability IN ('A','B','C','D','E','F')),
    root_origin_id      TEXT NOT NULL,          -- canonical root origin key to collapse circular reporting
    query_ref           TEXT NOT NULL,          -- exact endpoint/file/query executed
    content_sha256      TEXT NOT NULL,          -- SHA-256 digest of exact raw payload
    tlp_level           TEXT NOT NULL DEFAULT 'CLEAR',
    tainted_untrusted   BOOLEAN NOT NULL DEFAULT FALSE, -- CaMeL taint flag for hostile external text
    prompt_injection_hit BOOLEAN NOT NULL DEFAULT FALSE,
    raw_payload         JSONB NOT NULL,
    collected_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_receipts_inv ON evidence_receipts (investigation_id);
CREATE INDEX IF NOT EXISTS idx_receipts_sha ON evidence_receipts (content_sha256);
CREATE INDEX IF NOT EXISTS idx_receipts_root ON evidence_receipts (root_origin_id);

-- -----------------------------------------------------------------------------
-- 3. EXPLORATION GRAPH (Per-Investigation Cognitive Lineage + Active-SLAM)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS investigations (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title               TEXT NOT NULL,
    objective           TEXT NOT NULL,
    seed_type           TEXT NOT NULL,
    seed_value          TEXT NOT NULL,
    tlp_level           TEXT NOT NULL DEFAULT 'CLEAR',
    pap_mode            TEXT NOT NULL DEFAULT 'PASSIVE_ONLY',
    status              TEXT NOT NULL DEFAULT 'running', -- running, paused, completed, budget_exhausted
    max_hops            SMALLINT NOT NULL DEFAULT 2,
    max_intents         INTEGER NOT NULL DEFAULT 40,
    intents_executed    INTEGER NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id    UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    node_type           TEXT NOT NULL,          -- goal, intent, fact, claim, hypothesis, hint, constraint, hygiene_block
    status              TEXT NOT NULL DEFAULT 'pending', -- pending, running, completed, blocked, skipped
    priority            SMALLINT NOT NULL DEFAULT 50,
    hop_depth           SMALLINT NOT NULL DEFAULT 0,
    title               TEXT NOT NULL,
    content             JSONB NOT NULL DEFAULT '{}'::jsonb,
    admiralty_grade     TEXT,
    icd203_likelihood   TEXT,
    analytic_confidence TEXT,
    evidence_receipt_id UUID REFERENCES evidence_receipts(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_exp_nodes_inv_status ON exploration_nodes (investigation_id, node_type, status);

CREATE TABLE IF NOT EXISTS exploration_edges (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id    UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    from_node_id        UUID NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    to_node_id          UUID NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    edge_type           TEXT NOT NULL,          -- derived_from, yields, spawns, corroborates, contradicts, pivots_to, mitigates
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Anchors bridging Exploration Graph <-> Threat Reality Graph (enables Active-SLAM coverage & Silent Overlaps)
CREATE TABLE IF NOT EXISTS investigation_anchors (
    investigation_id    UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    exploration_node_id UUID NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    entity_id           UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    hop_depth           SMALLINT NOT NULL DEFAULT 0,
    explored_connectors JSONB NOT NULL DEFAULT '[]'::jsonb,
    anchored_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (exploration_node_id, entity_id)
);

CREATE INDEX IF NOT EXISTS idx_anchors_entity ON investigation_anchors (entity_id, investigation_id);

-- -----------------------------------------------------------------------------
-- 4. ANALYSIS OF COMPETING HYPOTHESES (ACH)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ach_hypotheses (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id    UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    code                TEXT NOT NULL,          -- H1, H2, H3, H4
    statement           TEXT NOT NULL,
    is_devils_advocate  BOOLEAN NOT NULL DEFAULT FALSE,
    inconsistency_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (investigation_id, code)
);

CREATE TABLE IF NOT EXISTS ach_matrix (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id    UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    hypothesis_id       UUID NOT NULL REFERENCES ach_hypotheses(id) ON DELETE CASCADE,
    evidence_label      TEXT NOT NULL,
    evidence_receipt_id UUID REFERENCES evidence_receipts(id),
    rating              TEXT NOT NULL CHECK (rating IN ('CC','C','N','I','II','ABSENT_I')),
    admiralty_grade     TEXT NOT NULL DEFAULT 'C3',
    rationale           TEXT,
    UNIQUE (hypothesis_id, evidence_label)
);

-- -----------------------------------------------------------------------------
-- 5. PIVOT HYGIENE CIDR TABLE (Fast PostgreSQL inet/cidr GiST lookups)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS pivot_hygiene_cidrs (
    id                  BIGSERIAL PRIMARY KEY,
    network             CIDR NOT NULL UNIQUE,
    category            TEXT NOT NULL,          -- cdn_cloudflare, cdn_fastly, cloud_aws, sinkhole, private_rfc1918, metadata, spamhaus_drop
    action              TEXT NOT NULL,          -- block, reroute, flag_malicious
    source_list         TEXT NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_hygiene_cidr_gist ON pivot_hygiene_cidrs USING GIST (network inet_ops);

-- -----------------------------------------------------------------------------
-- 6. CRYPTOGRAPHIC TAMPER-EVIDENT AUDIT LEDGER (Append-Only Hash Chain)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_ledger (
    seq                 BIGSERIAL PRIMARY KEY,
    investigation_id    UUID,
    event_type          TEXT NOT NULL,
    actor               TEXT NOT NULL,          -- planner, worker:<name>, policy_gate, analyst_hitl, exporter
    payload             JSONB NOT NULL,
    payload_canonical   TEXT NOT NULL DEFAULT '{}',
    prev_hash           TEXT NOT NULL,
    entry_hash          TEXT NOT NULL UNIQUE,
    recorded_at         TEXT NOT NULL
);

-- -----------------------------------------------------------------------------
-- 7. EVIDENCE-GATED RSI SHADOW LESSONS & TOOL-FREE DREAMER STAGING (Isolated)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS rsi_lessons (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    lesson_key          TEXT NOT NULL UNIQUE,
    cue                 TEXT NOT NULL,
    action              TEXT NOT NULL,
    domain_tag          TEXT NOT NULL DEFAULT 'general_cti',
    status              TEXT NOT NULL DEFAULT 'active',
    support_count       INTEGER NOT NULL DEFAULT 1,
    helpful_count       INTEGER NOT NULL DEFAULT 0,
    harmful_count       INTEGER NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retired_at          TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS rsi_lesson_evidence (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    lesson_id           UUID NOT NULL REFERENCES rsi_lessons(id) ON DELETE CASCADE,
    investigation_id    UUID NOT NULL,
    evidence_receipt_id UUID NOT NULL REFERENCES evidence_receipts(id),
    receipt_sha256      TEXT NOT NULL,
    recorded_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    withdrawn_at        TIMESTAMPTZ,
    UNIQUE (lesson_id, evidence_receipt_id)
);

CREATE TABLE IF NOT EXISTS rsi_lesson_usage (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    lesson_id           UUID NOT NULL REFERENCES rsi_lessons(id) ON DELETE CASCADE,
    investigation_id    UUID NOT NULL,
    mode                TEXT NOT NULL,
    prompt_block_sha256 TEXT NOT NULL,
    outcome             TEXT NOT NULL DEFAULT 'observed',
    used_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS dreamer_batches (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id    UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    mode                TEXT NOT NULL,
    origin              TEXT NOT NULL DEFAULT 'dreamer',
    prompt_nonce        TEXT NOT NULL,
    proposals           JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- -----------------------------------------------------------------------------
-- 8. NON-MONOTONIC BELIEF REVISION & BELL-LAPADULA SENSITIVE VALUE INDEX
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS receipt_retractions (
    receipt_id          UUID PRIMARY KEY REFERENCES evidence_receipts(id) ON DELETE CASCADE,
    investigation_id    UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    reason              TEXT NOT NULL,
    retracted_by        TEXT NOT NULL DEFAULT 'analyst',
    retracted_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_retractions_inv ON receipt_retractions (investigation_id);

CREATE TABLE IF NOT EXISTS tlp_sensitive_values (
    investigation_id    UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    normalized_value    TEXT NOT NULL,
    tlp_level           TEXT NOT NULL,
    source_name         TEXT NOT NULL DEFAULT 'sidecar',
    recorded_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (investigation_id, normalized_value)
);

CREATE INDEX IF NOT EXISTS idx_sensitive_tlp ON tlp_sensitive_values (tlp_level);

-- -----------------------------------------------------------------------------
-- 9. IOC DECAY & SIGHTING LIFECYCLE (CF-084 — Append-Only Sighting History)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS entity_sightings (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entity_id           UUID NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    investigation_id    UUID REFERENCES investigations(id) ON DELETE SET NULL,
    sighting_type       TEXT NOT NULL CHECK (sighting_type IN ('positive', 'false_positive', 'expiration', 'reconfirm')),
    source_name         TEXT NOT NULL DEFAULT 'analyst',
    confidence          SMALLINT NOT NULL DEFAULT 80 CHECK (confidence BETWEEN 0 AND 100),
    note                TEXT,
    observed_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    recorded_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_entity_sightings_entity ON entity_sightings (entity_id, observed_at);

-- -----------------------------------------------------------------------------
-- 10. VENDOR-GRADE UNC INTRUSION-SET CLUSTER LIFECYCLE (CF-087)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS unc_clusters (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cluster_code        TEXT NOT NULL UNIQUE,
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'merged', 'split', 'graduated')),
    graduated_name      TEXT,
    motivation          TEXT NOT NULL DEFAULT 'Unknown',
    summary             TEXT NOT NULL DEFAULT '',
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS unc_cluster_cases (
    cluster_id          UUID NOT NULL REFERENCES unc_clusters(id) ON DELETE CASCADE,
    investigation_id    UUID NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    attached_by         TEXT NOT NULL DEFAULT 'analyst',
    rationale           TEXT NOT NULL DEFAULT '',
    attached_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (cluster_id, investigation_id)
);

CREATE TABLE IF NOT EXISTS unc_cluster_transitions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_cluster_id   UUID NOT NULL REFERENCES unc_clusters(id) ON DELETE CASCADE,
    target_cluster_id   UUID REFERENCES unc_clusters(id) ON DELETE SET NULL,
    transition_type     TEXT NOT NULL,
    actor               TEXT NOT NULL DEFAULT 'analyst',
    rationale           TEXT NOT NULL,
    overlap_score       DOUBLE PRECISION,
    evidence_sha256     TEXT NOT NULL,
    details             JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_unc_transitions_src ON unc_cluster_transitions (source_cluster_id, created_at);
