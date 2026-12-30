-- =============================================================================
-- Enterprise Electrical Manual RAG — PostgreSQL 16 Production Schema
-- Executed by schema_owner; runtime app connects via non-owner role `app_rw`.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 0. Enterprise Department Registry (Single Source of Truth — eliminates department typos!)
CREATE TABLE IF NOT EXISTS departments (
    dept_code   TEXT PRIMARY KEY CHECK (dept_code ~ '^[a-z][a-z0-9_]{1,31}$'),
    dept_name   TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 1. Users & RBAC (Three-Officer Separation: sys_admin / sec_admin / auditor)
CREATE TABLE IF NOT EXISTS users (
    user_id               TEXT PRIMARY KEY,
    username              TEXT NOT NULL UNIQUE,
    password_hash         TEXT NOT NULL,
    role                  TEXT NOT NULL CHECK (role IN (
                              'guest_viewer', 'field_engineer', 'rd_engineer',
                              'doc_admin', 'sys_admin', 'sec_admin', 'auditor', 'super_admin'
                          )),
    department            TEXT NOT NULL DEFAULT 'general',
    managed_departments   TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    is_active             BOOLEAN NOT NULL DEFAULT TRUE,
    must_change_password  BOOLEAN NOT NULL DEFAULT FALSE,
    token_version         INTEGER NOT NULL DEFAULT 1,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until          TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. High-Sensitivity Password Reset Dual-Approval (sys_admin request -> sec_admin review)
CREATE TABLE IF NOT EXISTS password_reset_approvals (
    request_id      TEXT PRIMARY KEY,
    target_user_id  TEXT NOT NULL REFERENCES users(user_id),
    requested_by    TEXT NOT NULL REFERENCES users(user_id),
    approved_by     TEXT REFERENCES users(user_id),
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'consumed')),
    temp_password_hash TEXT,
    reason          TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    approved_at     TIMESTAMPTZ,
    CHECK (approved_by IS NULL OR requested_by <> approved_by)
);

-- 3. Document Families — Single Source of Truth for sensitivity & allowed departments!
-- Keeping sensitivity at family level prevents rollback-induced sensitivity downgrade.
CREATE TABLE IF NOT EXISTS document_families (
    doc_family_id       TEXT PRIMARY KEY,
    brand               TEXT NOT NULL,
    family_name         TEXT NOT NULL,
    sensitivity         TEXT NOT NULL CHECK (sensitivity IN (
                            'L1_PUBLIC', 'L2_INTERNAL', 'L3_CONFIDENTIAL', 'L4_RESTRICTED'
                        )),
    allowed_departments TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    owner_user_id       TEXT REFERENCES users(user_id),
    created_by          TEXT REFERENCES users(user_id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_doc_families_sensitivity ON document_families(sensitivity);

-- 4. Dual-Approval Requests for L4 (and special high-sensitivity) Access Grants
CREATE TABLE IF NOT EXISTS grant_requests (
    request_id      TEXT PRIMARY KEY,
    target_user_id  TEXT NOT NULL REFERENCES users(user_id),
    doc_family_id   TEXT NOT NULL REFERENCES document_families(doc_family_id) ON DELETE CASCADE,
    requested_by    TEXT NOT NULL REFERENCES users(user_id),
    approver_1      TEXT REFERENCES users(user_id),
    approver_2      TEXT REFERENCES users(user_id),
    expires_at      TIMESTAMPTZ,
    reason          TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'partially_approved', 'approved', 'rejected')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (approver_1 IS NULL OR approver_1 <> target_user_id),
    CHECK (approver_2 IS NULL OR approver_2 <> target_user_id),
    CHECK (approver_1 IS NULL OR approver_2 IS NULL OR approver_1 <> approver_2)
);

-- 5. Active Explicit Document-Family Grants (survives version upgrades & rollbacks)
CREATE TABLE IF NOT EXISTS user_document_grants (
    grant_id         TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    doc_family_id    TEXT NOT NULL REFERENCES document_families(doc_family_id) ON DELETE CASCADE,
    granted_by       TEXT NOT NULL REFERENCES users(user_id),
    grant_request_id TEXT REFERENCES grant_requests(request_id),
    expires_at       TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, doc_family_id),
    CHECK (granted_by <> user_id)
);

CREATE INDEX IF NOT EXISTS idx_user_grants_user ON user_document_grants(user_id);

-- 6. Documents (Versioned Manuals + State Machine + Tombstone 180-day Delayed Purge)
CREATE TABLE IF NOT EXISTS documents (
    doc_id                 TEXT PRIMARY KEY,
    doc_family_id          TEXT NOT NULL REFERENCES document_families(doc_family_id),
    file_name              TEXT NOT NULL,
    content_hash           TEXT NOT NULL,
    brand                  TEXT NOT NULL,
    device_models          TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    doc_version            TEXT NOT NULL,
    is_active              BOOLEAN NOT NULL DEFAULT FALSE,
    allow_cloud_egress     BOOLEAN NOT NULL DEFAULT FALSE,
    supersedes_doc_id      TEXT REFERENCES documents(doc_id),
    global_safety_warnings JSONB NOT NULL DEFAULT '[]'::JSONB,
    status                 TEXT NOT NULL DEFAULT 'pending' CHECK (status IN (
                               'pending', 'parsing', 'indexing', 'ready',
                               'superseded', 'failed', 'soft_deleted', 'purged'
                           )),
    parser_used            TEXT NOT NULL DEFAULT 'auto',
    chunking_strategy      TEXT NOT NULL DEFAULT 'structural',
    tokenizer_version      TEXT NOT NULL DEFAULT 'elec_v1',
    page_count             INTEGER NOT NULL DEFAULT 0,
    chunk_count            INTEGER NOT NULL DEFAULT 0,
    file_path              TEXT NOT NULL,
    uploaded_by            TEXT NOT NULL REFERENCES users(user_id),
    deleted_at             TIMESTAMPTZ,
    purge_after            TIMESTAMPTZ,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (doc_family_id, content_hash),
    UNIQUE (doc_family_id, doc_version)
);

CREATE INDEX IF NOT EXISTS idx_documents_active_ready ON documents(doc_family_id) WHERE is_active = TRUE AND status = 'ready';
CREATE INDEX IF NOT EXISTS idx_documents_purge ON documents(purge_after) WHERE status = 'soft_deleted';

-- 7. Emergency Dual-Approved Physical Purge (for accidental L4 uploaded as L1)
CREATE TABLE IF NOT EXISTS emergency_purge_requests (
    request_id   TEXT PRIMARY KEY,
    doc_id       TEXT NOT NULL REFERENCES documents(doc_id),
    requested_by TEXT NOT NULL REFERENCES users(user_id),
    approved_by  TEXT REFERENCES users(user_id),
    reason       TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'executed', 'rejected')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    executed_at  TIMESTAMPTZ,
    CHECK (approved_by IS NULL OR requested_by <> approved_by)
);

-- 8. Asynchronous Ingestion Jobs (PG SKIP LOCKED + 50-Page Batching + Visibility Timeout + DLQ)
CREATE TABLE IF NOT EXISTS ingestion_jobs (
    job_id            TEXT PRIMARY KEY,
    doc_id            TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    job_type          TEXT NOT NULL DEFAULT 'ingest' CHECK (job_type IN ('ingest', 'reindex', 'delete')),
    target_collection TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'pending' CHECK (status IN (
                          'pending', 'running', 'completed', 'failed', 'dead_letter'
                      )),
    stage             TEXT NOT NULL DEFAULT 'queued',
    progress_pct      INTEGER NOT NULL DEFAULT 0 CHECK (progress_pct >= 0 AND progress_pct <= 100),
    page_start        INTEGER,
    page_end          INTEGER,
    last_completed_page INTEGER NOT NULL DEFAULT 0,
    attempts          INTEGER NOT NULL DEFAULT 0,
    max_attempts      INTEGER NOT NULL DEFAULT 3,
    locked_by         TEXT,
    locked_at         TIMESTAMPTZ,
    error_message     TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at       TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_ingestion_jobs_claim ON ingestion_jobs(status, locked_at, created_at);

-- 9. Parent Chunks (Hard token limit <= 1200 + Code-level safety warning fields)
CREATE TABLE IF NOT EXISTS parent_chunks (
    parent_id           TEXT PRIMARY KEY,
    doc_id              TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    chunk_index         INTEGER NOT NULL,
    section_path        TEXT NOT NULL DEFAULT '',
    applicable_models   TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    page_start          INTEGER NOT NULL,
    page_end            INTEGER NOT NULL,
    chunk_type          TEXT NOT NULL DEFAULT 'text' CHECK (chunk_type IN ('text', 'table', 'warning', 'mixed')),
    has_safety_warning  BOOLEAN NOT NULL DEFAULT FALSE,
    safety_severity     TEXT CHECK (safety_severity IN ('DANGER', 'WARNING', 'CAUTION')),
    safety_warning_text TEXT,
    token_count         INTEGER NOT NULL CHECK (token_count >= 0 AND token_count <= 1200),
    content             TEXT NOT NULL,
    content_hash        TEXT NOT NULL DEFAULT '',
    metadata            JSONB NOT NULL DEFAULT '{}'::JSONB
);

CREATE INDEX IF NOT EXISTS idx_parent_chunks_doc ON parent_chunks(doc_id);

-- 10. Child Chunks (Persisted in PG so Qdrant is a 100% rebuildable derived index)
CREATE TABLE IF NOT EXISTS child_chunks (
    chunk_id          TEXT PRIMARY KEY,
    parent_id         TEXT NOT NULL REFERENCES parent_chunks(parent_id) ON DELETE CASCADE,
    doc_id            TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    chunk_index       INTEGER NOT NULL,
    applicable_models TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    page_start        INTEGER NOT NULL,
    page_end          INTEGER NOT NULL,
    chunk_type        TEXT NOT NULL DEFAULT 'text',
    token_count       INTEGER NOT NULL CHECK (token_count >= 0 AND token_count <= 450),
    content           TEXT NOT NULL,
    metadata          JSONB NOT NULL DEFAULT '{}'::JSONB
);

CREATE INDEX IF NOT EXISTS idx_child_chunks_doc ON child_chunks(doc_id);
CREATE INDEX IF NOT EXISTS idx_child_chunks_parent ON child_chunks(parent_id);

-- 11. Device Model Dictionary (Brand + Canonical Model unique, drives longest-boundary matching)
CREATE TABLE IF NOT EXISTS device_model_dict (
    id                  TEXT PRIMARY KEY,
    brand               TEXT NOT NULL,
    canonical_model     TEXT NOT NULL,
    aliases             TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    series              TEXT NOT NULL DEFAULT '',
    fault_code_patterns TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    updated_by          TEXT REFERENCES users(user_id),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (brand, canonical_model)
);

-- 12. Chat Sessions & Encrypted Permission-Revalidated Messages
CREATE TABLE IF NOT EXISTS sessions (
    session_id      TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    title           TEXT NOT NULL DEFAULT '新电气咨询会话',
    selected_models TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS messages (
    message_id                TEXT PRIMARY KEY,
    session_id                TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    role                      TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
    max_sensitivity           TEXT NOT NULL DEFAULT 'L1_PUBLIC',
    referenced_doc_family_ids TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    -- Plaintext fields are NULL when max_sensitivity is L3_CONFIDENTIAL or L4_RESTRICTED
    content                   TEXT,
    safety_warnings           JSONB NOT NULL DEFAULT '[]'::JSONB,
    citations                 JSONB NOT NULL DEFAULT '[]'::JSONB,
    verification_warnings     JSONB NOT NULL DEFAULT '[]'::JSONB,
    enc_key_version           TEXT,
    encrypted_payload         BYTEA,
    trace_id                  TEXT,
    trace_created_at          TIMESTAMPTZ,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, created_at ASC);

-- 13. User Feedback (linked to message_id FK + partitioned trace key pair)
CREATE TABLE IF NOT EXISTS feedback (
    feedback_id      TEXT PRIMARY KEY,
    message_id       TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    trace_id         TEXT NOT NULL,
    trace_created_at TIMESTAMPTZ NOT NULL,
    user_id          TEXT NOT NULL REFERENCES users(user_id),
    rating           SMALLINT NOT NULL CHECK (rating IN (-1, 1)),
    issue_tags       TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    comment          TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 14. Cross-Process Global LLM Concurrency Gate (shared across all Uvicorn workers!)
CREATE TABLE IF NOT EXISTS llm_concurrency_slots (
    slot_id      TEXT PRIMARY KEY,
    worker_pid   TEXT NOT NULL,
    user_id      TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('queued', 'running')),
    enqueued_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at   TIMESTAMPTZ,
    expires_at   TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_llm_slots_status ON llm_concurrency_slots(status, enqueued_at);

-- 15. Query Traces (Monthly Declarative Partitioning + L3/L4 Field Encryption + >=180d Retention)
CREATE TABLE IF NOT EXISTS query_traces (
    trace_id                    TEXT NOT NULL,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    user_id                     TEXT NOT NULL,
    session_id                  TEXT,
    max_sensitivity             TEXT NOT NULL DEFAULT 'L1_PUBLIC',
    referenced_doc_family_ids   TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    query_path                  TEXT NOT NULL DEFAULT 'first_turn',
    -- Plaintext query/answer fields are NULL for L3/L4 (encrypted into encrypted_sensitive_payload)
    raw_query                   TEXT,
    rewritten_query             TEXT,
    detected_models             TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    retrieval_meta              JSONB NOT NULL DEFAULT '[]'::JSONB,
    rerank_meta                 JSONB NOT NULL DEFAULT '[]'::JSONB,
    crag_retried                BOOLEAN NOT NULL DEFAULT FALSE,
    degraded_retrieval_only     BOOLEAN NOT NULL DEFAULT FALSE,
    queued_ms                   INTEGER NOT NULL DEFAULT 0,
    ambiguous_clarification     BOOLEAN NOT NULL DEFAULT FALSE,
    refused                     BOOLEAN NOT NULL DEFAULT FALSE,
    verification_warnings       JSONB NOT NULL DEFAULT '[]'::JSONB,
    ttft_ms                     INTEGER,
    total_ms                    INTEGER NOT NULL DEFAULT 0,
    prompt_tokens               INTEGER NOT NULL DEFAULT 0,
    completion_tokens           INTEGER NOT NULL DEFAULT 0,
    answer                      TEXT,
    citations                   JSONB NOT NULL DEFAULT '[]'::JSONB,
    enc_key_version             TEXT,
    encrypted_sensitive_payload BYTEA,
    redacted_summary            TEXT NOT NULL DEFAULT '',
    route_track                 TEXT NOT NULL DEFAULT 'A',
    router_confidence           REAL,
    cloud_consent               BOOLEAN NOT NULL DEFAULT FALSE,
    gateway_decision            TEXT NOT NULL DEFAULT '',
    react_steps                 SMALLINT NOT NULL DEFAULT 0,
    react_tool_calls            SMALLINT NOT NULL DEFAULT 0,
    fallback_reason             TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (trace_id, created_at)
) PARTITION BY RANGE (created_at);

-- 16. Admin & Security Audit Logs (Monthly Partitioned + Append-Only Hash Chain >=180d)
CREATE TABLE IF NOT EXISTS admin_audit_logs (
    audit_id      TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_user_id TEXT NOT NULL,
    actor_role    TEXT NOT NULL,
    action        TEXT NOT NULL,
    target_type   TEXT NOT NULL,
    target_id     TEXT NOT NULL,
    before_state  JSONB,
    after_state   JSONB,
    client_ip     TEXT NOT NULL DEFAULT '',
    prev_hash     TEXT NOT NULL,
    row_hash      TEXT NOT NULL,
    PRIMARY KEY (audit_id, created_at)
) PARTITION BY RANGE (created_at);

-- 17. Automated Evaluation & Ablation Runs
CREATE TABLE IF NOT EXISTS eval_runs (
    run_id            TEXT PRIMARY KEY,
    hardware_profile  TEXT NOT NULL,
    mode              TEXT NOT NULL,
    collection_name   TEXT NOT NULL,
    max_sensitivity   TEXT NOT NULL DEFAULT 'L1_PUBLIC',
    config_snapshot   JSONB NOT NULL DEFAULT '{}'::JSONB,
    summary_metrics   JSONB NOT NULL DEFAULT '{}'::JSONB,
    passed_acceptance BOOLEAN NOT NULL DEFAULT FALSE,
    case_details      JSONB NOT NULL DEFAULT '[]'::JSONB,
    created_by        TEXT REFERENCES users(user_id),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 18. Cloud Gateway Least-Privilege Views, Blocked Terms & Plaintext-Free Audit (V2.4)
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
