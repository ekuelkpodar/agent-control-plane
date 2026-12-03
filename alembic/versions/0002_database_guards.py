"""Database guards: append-only audit ledger and row-level security.

Revision ID: 0002_database_guards
Revises: 0001_initial

Installs (see acp.db.guards):
* triggers rejecting UPDATE / DELETE / TRUNCATE on audit_entries and
  audit_checkpoints;
* a tenant_isolation row-level-security policy on every tenant-scoped table.

When a later migration adds a tenant-scoped table, call install_guards again
in that migration so the new table gets its policy.
"""

from alembic import op

revision = "0002_database_guards"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    from acp.db.guards import install_guards

    install_guards(op.get_bind())


def downgrade() -> None:
    from acp.db.guards import remove_guards

    remove_guards(op.get_bind())
