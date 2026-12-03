"""FastAPI dependencies: container, DB session, authenticated context, RBAC."""

from __future__ import annotations

from fastapi import Depends, Request

from acp.core.container import AppContainer
from acp.core.errors import PolicyDenied
from acp.core.tenant import TenantContext
from acp.db import bind_tenant
from acp.governance.permissions import role_allows


def get_container(request: Request) -> AppContainer:
    return request.app.state.container


def get_tenant(request: Request) -> TenantContext:
    # Set by AuthMiddleware from the verified credential. (request.state is used
    # rather than a ContextVar because sync endpoints run in a worker thread.)
    return request.state.tenant


def get_session(request: Request, container: AppContainer = Depends(get_container)):
    session = container.session()
    tenant = getattr(request.state, "tenant", None)
    if tenant is not None:
        bind_tenant(session, tenant.tenant_id)  # Postgres RLS scope for this request
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def require(permission: str):
    """Route guard: the caller's role must hold ``permission``. Denials are
    written to the audit ledger. Every route under /api/v1 must use this
    (tests/security/test_route_guards.py enforces it)."""

    def _guard(request: Request, container: AppContainer = Depends(get_container)) -> TenantContext:
        tenant: TenantContext = request.state.tenant
        if role_allows(tenant.role, permission):
            return tenant
        with container.session() as session:
            bind_tenant(session, tenant.tenant_id)
            container.audit_ledger.append(
                session, tenant_id=tenant.tenant_id, event_type="PermissionDenied",
                actor={"type": tenant.auth_method, "principal": tenant.principal,
                       "role": tenant.role},
                action=permission, inputs={"path": request.url.path}, result="denied")
            session.commit()
        raise PolicyDenied(f"role {tenant.role!r} lacks permission {permission!r}")

    _guard.acp_permission = permission
    return _guard
