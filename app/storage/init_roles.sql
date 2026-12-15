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

-- Enforce Append-Only on admin_audit_logs for non-owner runtime account!
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE admin_audit_logs FROM app_rw;
GRANT SELECT, INSERT ON TABLE admin_audit_logs TO app_rw;
