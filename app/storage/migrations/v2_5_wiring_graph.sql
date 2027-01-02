-- =============================================================================
-- Migration v2.5: Electrical Terminal & Wiring Topology Graph (Graph-in-PG)
-- Idempotent migration executed by schema_owner.
--
-- Stores deterministic terminal definitions (`wiring_terminals`), wiring edges
-- (`wiring_edges`), and verifiable graph snapshots (`wiring_graph_snapshots`)
-- bound to `documents(doc_id)` so existing 4-level sensitivity RBAC, department
-- isolation, and cloud-llm-gateway SHA-256 content_hash checks apply seamlessly.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Terminal / Jumper / Pin Node Table
CREATE TABLE IF NOT EXISTS wiring_terminals (
    terminal_id      TEXT PRIMARY KEY,
    doc_id           TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    device_model     TEXT NOT NULL,
    terminal_code    TEXT NOT NULL,
    terminal_group   TEXT NOT NULL DEFAULT '',
    signal_spec      TEXT NOT NULL DEFAULT '',
    jumper_ref       TEXT NOT NULL DEFAULT '',
    jumper_default   TEXT NOT NULL DEFAULT '',
    diagram_ref      TEXT NOT NULL DEFAULT '',
    page_num         INTEGER NOT NULL DEFAULT 1,
    source_parent_id TEXT REFERENCES parent_chunks(parent_id) ON DELETE SET NULL,
    verified         BOOLEAN NOT NULL DEFAULT FALSE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_wiring_terminals_doc ON wiring_terminals(doc_id);
CREATE INDEX IF NOT EXISTS idx_wiring_terminals_model_code
    ON wiring_terminals(UPPER(device_model), UPPER(terminal_code));

-- 2. Wiring Connection / Short-Circuit / Jumper Edge Table
CREATE TABLE IF NOT EXISTS wiring_edges (
    edge_id          TEXT PRIMARY KEY,
    doc_id           TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    device_model     TEXT NOT NULL,
    src_node         TEXT NOT NULL,
    dst_node         TEXT NOT NULL,
    relation_type    TEXT NOT NULL DEFAULT 'connects_to',
    wire_spec        TEXT NOT NULL DEFAULT '',
    condition        TEXT NOT NULL DEFAULT '',
    page_num         INTEGER NOT NULL DEFAULT 1,
    source_parent_id TEXT REFERENCES parent_chunks(parent_id) ON DELETE SET NULL,
    verified         BOOLEAN NOT NULL DEFAULT FALSE,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_wiring_edges_doc ON wiring_edges(doc_id);
CREATE INDEX IF NOT EXISTS idx_wiring_edges_model_src
    ON wiring_edges(UPPER(device_model), UPPER(src_node));
CREATE INDEX IF NOT EXISTS idx_wiring_edges_model_dst
    ON wiring_edges(UPPER(device_model), UPPER(dst_node));

-- 3. Deterministic Per-(doc_id, device_model) Wiring Graph Evidence Snapshots
-- Enables cloud-llm-gateway SHA-256 content_hash verification without relaxing any security gate.
CREATE TABLE IF NOT EXISTS wiring_graph_snapshots (
    snapshot_id      TEXT PRIMARY KEY,
    doc_id           TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    device_model     TEXT NOT NULL,
    content          TEXT NOT NULL,
    content_hash     TEXT NOT NULL,
    page_start       INTEGER NOT NULL DEFAULT 1,
    page_end         INTEGER NOT NULL DEFAULT 1,
    terminal_count   INTEGER NOT NULL DEFAULT 0,
    edge_count       INTEGER NOT NULL DEFAULT 0,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_wiring_snapshots_doc_model
    ON wiring_graph_snapshots(doc_id, UPPER(device_model));

-- 4. Extend least-privilege read-only hash view for cloud-llm-gateway (L1 + allow_cloud_egress ONLY)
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
   AND d.status = 'ready'
UNION ALL
SELECT s.snapshot_id AS parent_id,
       s.doc_id,
       s.content_hash
  FROM wiring_graph_snapshots s
  JOIN documents d ON d.doc_id = s.doc_id
  JOIN document_families df ON df.doc_family_id = d.doc_family_id
 WHERE df.sensitivity = 'L1_PUBLIC'
   AND d.allow_cloud_egress = TRUE
   AND d.is_active = TRUE
   AND d.status = 'ready';

-- 5. Least-privilege grants (app_rw reads/writes graph tables; gateway_ro remains view-only)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE wiring_terminals, wiring_edges, wiring_graph_snapshots TO app_rw;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_ro') THEN
        GRANT SELECT ON v_parent_cloud_hashes TO gateway_ro;
    END IF;
END
$$;
