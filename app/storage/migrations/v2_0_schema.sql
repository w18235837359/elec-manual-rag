-- =============================================================================
-- ElecManual RAG V2.0 Incremental Migration (18 Tables -> 21 Tables)
-- Idempotent & backward-compatible with V1.0.0 data.
-- Executed by schema_owner; runtime app connects via non-owner role `app_rw`.
-- =============================================================================

-- 1. document_families incremental columns
-- Note: users.token_version already exists in V1 schema.sql (L27) and is reused directly.
ALTER TABLE document_families
    ADD COLUMN IF NOT EXISTS auth_version INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS header_footer_policy JSONB NOT NULL DEFAULT '{}'::JSONB,
    ADD COLUMN IF NOT EXISTS cloud_eligible BOOLEAN NOT NULL DEFAULT FALSE;

-- 2. documents & chunk table versioning (supports PG + Qdrant true blue/green re-parse)
ALTER TABLE documents
    ADD COLUMN IF NOT EXISTS active_index_gen INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS page_label_map JSONB NOT NULL DEFAULT '{}'::JSONB,
    ADD COLUMN IF NOT EXISTS diagram_pages INTEGER[] NOT NULL DEFAULT ARRAY[]::INTEGER[],
    ADD COLUMN IF NOT EXISTS parser_version TEXT NOT NULL DEFAULT 'parser_v2';

ALTER TABLE parent_chunks
    ADD COLUMN IF NOT EXISTS index_generation INTEGER NOT NULL DEFAULT 1;
ALTER TABLE child_chunks
    ADD COLUMN IF NOT EXISTS index_generation INTEGER NOT NULL DEFAULT 1;

CREATE INDEX IF NOT EXISTS idx_parent_chunks_doc_gen
    ON parent_chunks (doc_id, index_generation);
CREATE INDEX IF NOT EXISTS idx_child_chunks_doc_gen
    ON child_chunks (doc_id, index_generation);

-- 3. Cross-worker shared sliding-window preview rate-limit table (no Redis required)
CREATE TABLE IF NOT EXISTS preview_rate_events (
    event_id       BIGSERIAL PRIMARY KEY,
    user_id        TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    doc_id         TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    pdf_page_index INTEGER NOT NULL CHECK (pdf_page_index >= 1),
    event_type     TEXT NOT NULL CHECK (event_type IN ('page', 'tile')),
    tile_key       TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_preview_rate_user_time
    ON preview_rate_events (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_preview_rate_user_doc_page_time
    ON preview_rate_events (user_id, doc_id, pdf_page_index, created_at DESC);

-- 4. Blind watermark ID traceability table (append-only for app_rw, >= 180-day retention)
CREATE TABLE IF NOT EXISTS preview_watermarks (
    watermark_id   TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL REFERENCES users(user_id),
    username       TEXT NOT NULL,
    client_ip      TEXT NOT NULL,
    doc_id         TEXT NOT NULL REFERENCES documents(doc_id),
    pdf_page_index INTEGER NOT NULL CHECK (pdf_page_index >= 1),
    audit_id       TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_preview_wm_doc_time
    ON preview_watermarks (doc_id, created_at DESC);

-- 5. Encrypted evaluation case store (Data Flywheel: L1-L3 only, never L4, never in Git)
CREATE TABLE IF NOT EXISTS eval_cases (
    case_id             TEXT PRIMARY KEY,
    dataset_split       TEXT NOT NULL CHECK (dataset_split IN ('regression', 'holdout')),
    holdout_version     TEXT NOT NULL DEFAULT '',
    source_feedback_id  TEXT REFERENCES feedback(feedback_id) ON DELETE SET NULL,
    sensitivity         TEXT NOT NULL CHECK (sensitivity IN (
                            'L1_PUBLIC', 'L2_INTERNAL', 'L3_CONFIDENTIAL'
                        )),
    doc_family_ids      TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    question_plain      TEXT,
    expected_pages      JSONB NOT NULL DEFAULT '[]'::JSONB,
    expected_points     JSONB,
    enc_key_version     TEXT,
    encrypted_payload   BYTEA,
    question_embedding  DOUBLE PRECISION[],
    embedding_model     TEXT NOT NULL DEFAULT '',
    content_reviewed_by TEXT REFERENCES users(user_id),
    review_status       TEXT NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending', 'approved', 'rejected')),
    review_note         TEXT NOT NULL DEFAULT '',
    created_by          TEXT NOT NULL REFERENCES users(user_id),
    reviewed_by         TEXT REFERENCES users(user_id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_eval_cases_split_sens
    ON eval_cases (dataset_split, sensitivity, review_status, created_at DESC);
