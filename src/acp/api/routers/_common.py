"""Shared router helpers: error mapping."""

from __future__ import annotations

from fastapi import HTTPException

from acp.core.errors import (
    ApprovalRequired,
    BudgetExhausted,
    Conflict,
    InvalidTransition,
    NotFound,
    PolicyDenied,
    SecurityViolation,
)


def actor_of(tenant) -> dict:
    return {"type": tenant.auth_method, "principal": tenant.principal, "role": tenant.role}


def audit_admin(container, session, tenant, *, event_type: str, action: str,
                inputs: dict | None = None, result: str = "ok"):
    """Administrative changes (registrations, grants, policy, budgets, keys,
    switches) are ledger events like any agent action."""
    return container.audit_ledger.append(
        session, tenant_id=tenant.tenant_id, event_type=event_type, actor=actor_of(tenant),
        action=action, inputs=inputs or {}, result=result)


def http_error(exc: Exception) -> HTTPException:
    # Cross-tenant attempts must surface to the app-level exception handler,
    # which audits SecurityViolationDetected before responding. Never swallow.
    if isinstance(exc, SecurityViolation):
        raise exc
    if isinstance(exc, NotFound):
        return HTTPException(404, str(exc))
    if isinstance(exc, PolicyDenied):
        return HTTPException(403, {"decision": "deny", "reason": exc.reason, "reasons": exc.reasons})
    if isinstance(exc, BudgetExhausted):
        return HTTPException(403, {"decision": "deny", "reason": str(exc)})
    if isinstance(exc, InvalidTransition):
        return HTTPException(409, str(exc))
    if isinstance(exc, Conflict):
        return HTTPException(409, str(exc))
    if isinstance(exc, ApprovalRequired):
        return HTTPException(202, {"approval_id": exc.approval_id, "status": "approval_required"})
    raise exc
