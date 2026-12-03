"""Database plumbing: engine, session factory, tenant binding, dev init."""

from __future__ import annotations

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from acp.db.models import Base

_engines: dict[str, object] = {}
_SessionFactory: dict[str, sessionmaker] = {}


def get_engine(database_url: str):
    if database_url not in _engines:
        kwargs = {}
        if database_url.startswith("sqlite"):
            kwargs["connect_args"] = {"check_same_thread": False}
        _engines[database_url] = create_engine(database_url, pool_pre_ping=True, **kwargs)
    return _engines[database_url]


def get_session_factory(database_url: str):
    if database_url not in _SessionFactory:
        _SessionFactory[database_url] = sessionmaker(
            bind=get_engine(database_url), autoflush=False, expire_on_commit=False)
    return _SessionFactory[database_url]


def bind_tenant(session: Session, tenant_id: str) -> Session:
    """Scope the session to one tenant for Postgres row-level security.

    The setting is transaction-local, so it is re-applied at the start of every
    transaction the session opens (see _apply_tenant)."""
    session.info["tenant_id"] = tenant_id
    if session.in_transaction():
        _set_tenant(session.connection(), tenant_id)
    return session


def _set_tenant(connection, tenant_id: str) -> None:
    if connection.dialect.name == "postgresql":
        connection.exec_driver_sql(
            "SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))


@event.listens_for(Session, "after_begin")
def _apply_tenant(session, transaction, connection):
    tenant_id = session.info.get("tenant_id")
    if tenant_id:
        _set_tenant(connection, tenant_id)


def init_db(database_url: str) -> None:
    """Development startup: create tables and install the database guards.
    Production uses Alembic (``alembic upgrade head``), which does the same."""
    from acp.db.guards import install_guards

    engine = get_engine(database_url)
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        install_guards(conn)


def reset_db_cache() -> None:
    """Test helper: drop cached engines/session factories so fresh DB URLs can be used."""
    for engine in _engines.values():
        engine.dispose()
    _engines.clear()
    _SessionFactory.clear()
