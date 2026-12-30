-- V2.3/V2.6 Phase 1 Migration: Add intent routing & Track B/C observability columns to partitioned query_traces.
-- Safe & idempotent on PostgreSQL 16 (automatically propagates to all existing and future monthly partitions).

ALTER TABLE query_traces
    ADD COLUMN IF NOT EXISTS route_track       TEXT NOT NULL DEFAULT 'A',
    ADD COLUMN IF NOT EXISTS router_confidence REAL,
    ADD COLUMN IF NOT EXISTS cloud_consent     BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS gateway_decision  TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS react_steps       SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS react_tool_calls  SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS fallback_reason   TEXT NOT NULL DEFAULT '';
