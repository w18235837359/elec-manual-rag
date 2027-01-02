-- =============================================================================
-- Migration v2.6: Transactional Outbox for PG <-> Qdrant Index Consistency
-- Idempotent migration executed by schema_owner.
--
-- Eliminates dual-write ghosts (orphan vectors on delete/failure, missing
-- vectors on partial crash) by recording index mutations in the SAME PG
-- transaction as document state transitions, relayed idempotently by rag-worker.
-- =============================================================================

CREATE TABLE IF NOT EXISTS index_outbox (
    job_id        TEXT PRIMARY KEY,
    doc_id        TEXT NOT NULL,
    doc_version   TEXT NOT NULL DEFAULT '',
    op            TEXT NOT NULL CHECK (op IN ('upsert', 'delete')),
    content_hash  TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'done', 'failed')),
    retry_count   INTEGER NOT NULL DEFAULT 0,
    max_retries   INTEGER NOT NULL DEFAULT 5,
    next_retry_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_by     TEXT,
    locked_at     TIMESTAMPTZ,
    last_error    TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_index_outbox_claim
    ON index_outbox(status, next_retry_at, created_at)
    WHERE status IN ('pending', 'running');

CREATE INDEX IF NOT EXISTS idx_index_outbox_doc_op
    ON index_outbox(doc_id, op, status);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE index_outbox TO app_rw;
    END IF;
END
$$;
