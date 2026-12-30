-- =============================================================================
-- PostgreSQL Role & Least-Privilege Bootstrap Script
-- Ensures `app_rw` is NOT the table owner, so REVOKE UPDATE/DELETE on
-- `admin_audit_logs` is strictly enforced by PostgreSQL itself.
-- =============================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
        CREATE ROLE app_rw LOGIN PASSWORD 'CHANGE_ME_STRONG_APP_RW_PASSWORD';
    END IF;
END
$$;

GRANT CONNECT ON DATABASE elec_rag TO app_rw;
GRANT USAGE ON SCHEMA public TO app_rw;

-- Grant standard CRUD on operational tables
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_rw;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_rw;

-- Enforce Append-Only on admin_audit_logs and cloud_egress_audit for non-owner runtime account!
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE admin_audit_logs FROM app_rw;
GRANT SELECT, INSERT ON TABLE admin_audit_logs TO app_rw;

DO $$
BEGIN
    IF to_regclass('public.cloud_egress_audit') IS NOT NULL THEN
        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE cloud_egress_audit FROM app_rw;
        GRANT SELECT, INSERT ON TABLE cloud_egress_audit TO app_rw;
    END IF;
END
$$;

-- Least-privilege role `gateway_ro` for cloud-llm-gateway (read-only views + append-only audit)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gateway_ro') THEN
        CREATE ROLE gateway_ro LOGIN PASSWORD 'CHANGE_ME_STRONG_GATEWAY_RO_PASSWORD';
    END IF;
END
$$;

GRANT CONNECT ON DATABASE elec_rag TO gateway_ro;
GRANT USAGE ON SCHEMA public TO gateway_ro;
DO $$
BEGIN
    IF to_regclass('public.v_doc_cloud_policy') IS NOT NULL THEN
        GRANT SELECT ON v_doc_cloud_policy, v_parent_cloud_hashes, cloud_blocked_terms TO gateway_ro;
    END IF;
    IF to_regclass('public.cloud_egress_audit') IS NOT NULL THEN
        GRANT SELECT, INSERT ON TABLE cloud_egress_audit TO gateway_ro;
        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE cloud_egress_audit FROM gateway_ro;
    END IF;
END
$$;
