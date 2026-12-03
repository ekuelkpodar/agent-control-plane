-- Database roles for the Agent Control Plane.
--
-- Run once as the role that owns the schema (the one `alembic upgrade head`
-- runs as), AFTER the migrations. Then point the services at:
--
--   API     -> acp_app     (row-level security applies; cannot rewrite the ledger)
--   worker  -> the owner   (spans tenants: outbox relay, checkpoints, retention)
--   auditor -> acp_auditor (optional read-only access for external review)
--
-- Set real passwords out of band, e.g.  ALTER ROLE acp_app PASSWORD '...';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'acp_app') THEN
        CREATE ROLE acp_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'acp_auditor') THEN
        CREATE ROLE acp_auditor LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END $$;

GRANT USAGE ON SCHEMA public TO acp_app, acp_auditor;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO acp_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO acp_app;
-- Tables added by later migrations (run by the owning role) are usable by the
-- application without re-running this file.
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO acp_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO acp_app;

-- The ledger and its checkpoints are insert-only for the application, in
-- addition to the append-only triggers.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_entries, audit_checkpoints FROM acp_app;
-- The application never changes the schema or the migration state.
REVOKE ALL ON alembic_version FROM acp_app;
GRANT SELECT ON alembic_version TO acp_app;

-- Read-only reviewer. Row-level security still applies: set app.tenant_id
-- for the tenant under review, e.g.  SET app.tenant_id = 'bank';
GRANT SELECT ON audit_entries, audit_chain_heads, audit_checkpoints, approvals,
                tasks, task_steps, agents, tools, policy_bundles, delegations
    TO acp_auditor;
