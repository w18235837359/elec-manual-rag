-- =============================================================================
-- Migration v2.4: Cloud LLM Gateway (OpenAI API / SGLang) & Track-C ReAct Schema
-- Idempotent migration executed by schema_owner.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Explicit per-document opt-in flag for external cloud egress (never defaults to TRUE)
ALTER TABLE documents
    ADD COLUMN IF NOT EXISTS allow_cloud_egress BOOLEAN NOT NULL DEFAULT FALSE;

-- 2. Parent chunk SHA-256 content_hash for tamper-proof gateway evidence verification
ALTER TABLE parent_chunks
    ADD COLUMN IF NOT EXISTS content_hash TEXT;

UPDATE parent_chunks
   SET content_hash = encode(digest(content, 'sha256'), 'hex')
 WHERE content_hash IS NULL OR content_hash = '';

ALTER TABLE parent_chunks
    ALTER COLUMN content_hash SET NOT NULL;

-- 3. Least-privilege read-only views for cloud-llm-gateway (never exposes raw chunk text tables)
CREATE OR REPLACE VIEW v_doc_cloud_policy AS
SELECT d.doc_id,
       d.doc_family_id,
       df.sensitivity,
       d.allow_cloud_egress,
       d.is_active,
       d.status
  FROM documents d
  JOIN document_families df ON df.doc_family_id = d.doc_family_id;

CREATE OR REPLACE VIEW v_parent_cloud_hashes AS
SELECT p.parent_id,
       p.doc_id,
       p.content_hash
  FROM parent_chunks p
  JOIN documents d ON d.doc_id = p.doc_id
  JOIN document_families df ON df.doc_family_id = d.doc_family_id
 WHERE df.sensitivity = 'L1_PUBLIC'
   AND d.allow_cloud_egress = TRUE
   AND d.is_active = TRUE
   AND d.status = 'ready';

-- 4. Internal sensitive dictionary maintained by sec_admin for hard blocking at gateway
CREATE TABLE IF NOT EXISTS cloud_blocked_terms (
    term_id     TEXT PRIMARY KEY,
    pattern     TEXT NOT NULL,
    is_regex    BOOLEAN NOT NULL DEFAULT FALSE,
    category    TEXT NOT NULL DEFAULT 'internal_keyword',
    description TEXT NOT NULL DEFAULT '',
    is_active   BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by  TEXT REFERENCES users(user_id),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cloud_blocked_terms_active ON cloud_blocked_terms(is_active);

-- 5. Plaintext-free, Append-Only cloud egress audit log (Three-Officer compliant)
CREATE TABLE IF NOT EXISTS cloud_egress_audit (
    audit_id         TEXT PRIMARY KEY,
    trace_id         TEXT NOT NULL,
    user_id          TEXT NOT NULL,
    provider_mode    TEXT NOT NULL,
    model            TEXT NOT NULL,
    prompt_hash      TEXT NOT NULL,
    prompt_len       INTEGER NOT NULL,
    doc_ids          TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    parent_ids       TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    cloud_consent    BOOLEAN NOT NULL,
    gateway_decision TEXT NOT NULL,
    deny_detail      TEXT NOT NULL DEFAULT '',
    upstream_status  INTEGER NOT NULL DEFAULT 0,
    latency_ms       INTEGER NOT NULL DEFAULT 0,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cloud_audit_trace ON cloud_egress_audit(trace_id);
CREATE INDEX IF NOT EXISTS idx_cloud_audit_user_day ON cloud_egress_audit(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_cloud_audit_created ON cloud_egress_audit(created_at DESC);

-- 6. Enforce Append-Only on cloud_egress_audit for app_rw (overrides ALTER DEFAULT PRIVILEGES)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE cloud_egress_audit FROM app_rw;
        GRANT SELECT, INSERT ON TABLE cloud_egress_audit TO app_rw;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE cloud_blocked_terms TO app_rw;
    END IF;
END
$$;

-- 7. Least-privilege PG role `gateway_ro` exclusively for cloud-llm-gateway
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_ro') THEN
        CREATE ROLE gateway_ro LOGIN PASSWORD 'CHANGE_ME_STRONG_GATEWAY_RO_PASSWORD';
    END IF;
END
$$;

GRANT CONNECT ON DATABASE elec_rag TO gateway_ro;
GRANT USAGE ON SCHEMA public TO gateway_ro;
GRANT SELECT ON v_doc_cloud_policy, v_parent_cloud_hashes, cloud_blocked_terms TO gateway_ro;
GRANT SELECT, INSERT ON TABLE cloud_egress_audit TO gateway_ro;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE cloud_egress_audit FROM gateway_ro;
