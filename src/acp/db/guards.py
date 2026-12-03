"""Database-level guards that hold even if the application is bypassed.

* Append-only triggers: UPDATE/DELETE (and TRUNCATE on Postgres) on the audit
  ledger raise an error. Installed on SQLite and Postgres.
* Row-level security (Postgres): every tenant-scoped table only exposes rows
  whose ``tenant_id`` equals the transaction's ``app.tenant_id`` setting, which
  ``acp.db.bind_tenant`` sets for each request.

RLS is ENABLEd but not FORCEd: the table owner (used for migrations and by the
worker, which legitimately spans tenants) bypasses it. The API must therefore
connect as a non-owner role; ``infrastructure/postgres/roles.sql`` creates one
and the production posture check refuses to start the API as an RLS-exempt role.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection

from acp.db.models import Base

APPEND_ONLY_TABLES = ("audit_entries", "audit_checkpoints")
# Looked up before the tenant is known (authentication) or not tenant data at all.
RLS_EXEMPT = {"api_keys"}


def rls_tables() -> list[str]:
    return sorted(
        t.name for t in Base.metadata.sorted_tables
        if "tenant_id" in t.c and t.name not in RLS_EXEMPT
    )


def _existing(conn: Connection, tables) -> list[str]:
    """Guards are (re)installed by several migrations; at an older revision
    some of the tables the models describe do not exist yet."""
    from sqlalchemy import inspect

    present = set(inspect(conn).get_table_names())
    return [t for t in tables if t in present]


def install_guards(conn: Connection) -> None:
    dialect = conn.dialect.name
    if dialect == "sqlite":
        for table in _existing(conn, APPEND_ONLY_TABLES):
            for op in ("UPDATE", "DELETE"):
                conn.execute(text(
                    f"CREATE TRIGGER IF NOT EXISTS {table}_no_{op.lower()} "
                    f"BEFORE {op} ON {table} BEGIN "
                    f"SELECT RAISE(ABORT, '{table} is append-only'); END"))
        return
    if dialect != "postgresql":
        return
    conn.execute(text("""
        CREATE OR REPLACE FUNCTION acp_append_only() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION '% is append-only (% rejected)', TG_TABLE_NAME, TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$ LANGUAGE plpgsql"""))
    for table in _existing(conn, APPEND_ONLY_TABLES):
        conn.execute(text(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}"))
        conn.execute(text(
            f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION acp_append_only()"))
        conn.execute(text(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}"))
        conn.execute(text(
            f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
            f"FOR EACH STATEMENT EXECUTE FUNCTION acp_append_only()"))
    for table in _existing(conn, rls_tables()):
        conn.execute(text(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"))
        conn.execute(text(f"DROP POLICY IF EXISTS tenant_isolation ON {table}"))
        conn.execute(text(
            f"CREATE POLICY tenant_isolation ON {table} "
            f"USING (tenant_id = current_setting('app.tenant_id', true)) "
            f"WITH CHECK (tenant_id = current_setting('app.tenant_id', true))"))


def remove_guards(conn: Connection) -> None:
    dialect = conn.dialect.name
    if dialect == "sqlite":
        for table in APPEND_ONLY_TABLES:
            for op in ("update", "delete"):
                conn.execute(text(f"DROP TRIGGER IF EXISTS {table}_no_{op}"))
        return
    if dialect != "postgresql":
        return
    for table in _existing(conn, APPEND_ONLY_TABLES):
        conn.execute(text(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}"))
        conn.execute(text(f"DROP TRIGGER IF EXISTS {table}_no_truncate ON {table}"))
    for table in _existing(conn, rls_tables()):
        conn.execute(text(f"DROP POLICY IF EXISTS tenant_isolation ON {table}"))
        conn.execute(text(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY"))
    conn.execute(text("DROP FUNCTION IF EXISTS acp_append_only()"))


def rls_effective(conn: Connection) -> bool | None:
    """True if RLS constrains this connection's role. None when not Postgres."""
    if conn.dialect.name != "postgresql":
        return None
    row = conn.execute(text("""
        SELECT r.rolsuper OR r.rolbypassrls AS bypass,
               EXISTS (SELECT 1 FROM pg_class c
                       WHERE c.relname = 'audit_entries' AND c.relowner = r.oid) AS owner,
               (SELECT relrowsecurity FROM pg_class WHERE relname = 'audit_entries') AS enabled
        FROM pg_roles r WHERE r.rolname = current_user""")).one()
    return bool(row.enabled) and not row.bypass and not row.owner
