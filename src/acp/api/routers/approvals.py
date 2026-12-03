"""Approvals (HITL) endpoints. The approver is always the authenticated caller."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.api.deps import get_container, get_session, require
from acp.api.routers._common import actor_of, audit_admin, http_error
from acp.api.schemas import ApprovalDecide, ApprovalDelegationCreate
from acp.core.container import AppContainer
from acp.core.errors import PolicyDenied
from acp.core.tenant import TenantContext
from acp.core.utils import utcnow
from acp.db.models import Approval, ApprovalDelegation
from acp.governance import approvals as approval_svc
from acp.governance.permissions import role_allows

router = APIRouter(prefix="/approvals", tags=["approvals"])


@router.get("")
def list_approvals(status: str | None = Query(default=None),
                   task_id: str | None = Query(default=None),
                   escalated: bool | None = Query(default=None),
                   session: Session = Depends(get_session),
                   tenant: TenantContext = Depends(require("approvals.read"))):
    """List approvals. Filters: ?status=requested (default view for approvers),
    ?task_id=<id> (per-task approvals)."""
    approval_svc.sweep_expired(session, tenant.tenant_id)  # timeout == DENY surfaces here
    q = select(Approval).where(Approval.tenant_id == tenant.tenant_id)
    if status:
        q = q.where(Approval.status == status)
    if task_id:
        q = q.where(Approval.task_id == task_id)
    if escalated is not None:
        q = q.where(Approval.escalated_at.is_not(None) if escalated
                    else Approval.escalated_at.is_(None))
    rows = session.execute(q.order_by(Approval.requested_at.desc())).scalars().all()
    session.commit()
    return {"items": [approval_svc.to_dict(a) for a in rows]}


# ---- delegation of approval authority (declared before /{approval_id}) ----

@router.post("/delegations", status_code=201)
def create_delegation(body: ApprovalDelegationCreate, session: Session = Depends(get_session),
                      tenant: TenantContext = Depends(require("approvals.delegate")),
                      container: AppContainer = Depends(get_container)):
    """Lend the caller's approval authority to another principal for a bounded
    time. Only someone who may decide approvals can delegate, and only their own
    authority."""
    if not role_allows(tenant.role, "approvals.decide"):
        raise HTTPException(403, "only a principal with approval authority can delegate it")
    try:
        row = approval_svc.create_delegation(
            session, tenant_id=tenant.tenant_id, delegator=tenant.principal,
            delegator_role=tenant.role, delegate=body.delegate,
            expires_in_hours=body.expires_in_hours, max_risk_level=body.max_risk_level,
            reason=body.reason)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except Exception as exc:
        raise http_error(exc) from exc
    audit_admin(container, session, tenant, event_type="ApprovalAuthorityDelegated",
                action="approval.delegate", inputs=approval_svc.delegation_to_dict(row))
    return approval_svc.delegation_to_dict(row)


@router.get("/delegations")
def list_delegations(session: Session = Depends(get_session),
                     tenant: TenantContext = Depends(require("approvals.read"))):
    rows = session.execute(
        select(ApprovalDelegation).where(ApprovalDelegation.tenant_id == tenant.tenant_id)
        .order_by(ApprovalDelegation.created_at.desc())).scalars().all()
    return {"items": [approval_svc.delegation_to_dict(r) for r in rows]}


@router.delete("/delegations/{delegation_id}")
def revoke_delegation(delegation_id: str, session: Session = Depends(get_session),
                      tenant: TenantContext = Depends(require("approvals.delegate")),
                      container: AppContainer = Depends(get_container)):
    row = session.execute(
        select(ApprovalDelegation).where(ApprovalDelegation.id == delegation_id,
                                         ApprovalDelegation.tenant_id == tenant.tenant_id)
    ).scalars().first()
    if row is None:
        raise HTTPException(404, "delegation not found")
    if row.delegator != tenant.principal and not role_allows(tenant.role, "approvals.manage"):
        raise HTTPException(403, "only the delegator or a tenant admin can revoke a delegation")
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        audit_admin(container, session, tenant, event_type="ApprovalDelegationRevoked",
                    action="approval.delegate.revoke", inputs={"delegation_id": row.id})
    return approval_svc.delegation_to_dict(row)


@router.get("/{approval_id}")
def get_approval(approval_id: str, session: Session = Depends(get_session),
                 tenant: TenantContext = Depends(require("approvals.read"))):
    """The evidence an approver decides on: the exact action, risk and policy reasons."""
    try:
        row = approval_svc.get_approval(session, tenant.tenant_id, approval_id)
        return {**approval_svc.to_dict(row), "action_detail": row.action_detail}
    except Exception as exc:
        raise http_error(exc) from exc


def _decide(approval_id: str, body: ApprovalDecide, approve: bool, session: Session,
            tenant: TenantContext, container: AppContainer):
    # 0.1 clients send ``decided_by``. It is accepted so they keep working and
    # is never used: the decision is attributed to the authenticated caller.
    try:
        try:
            row = approval_svc.decide(
                session, tenant_id=tenant.tenant_id, approval_id=approval_id, approve=approve,
                decided_by=tenant.principal, note=body.note, role=tenant.role,
                auth_method=tenant.auth_method,
                allow_self_approval=container.settings.allow_self_approval,
                has_authority=role_allows(tenant.role, "approvals.decide"))
        except PolicyDenied as exc:
            container.audit_ledger.append(
                session, tenant_id=tenant.tenant_id, event_type="PermissionDenied",
                actor=actor_of(tenant), action="approval.decide",
                inputs={"approval_id": approval_id, "reason": exc.reason}, result="denied")
            session.commit()
            raise
        final = row.status in ("approved", "rejected")
        event = ("ApprovalGranted" if row.status == "approved" else
                 "ApprovalRejected" if row.status == "rejected" else "ApprovalRecorded")
        container.audit_ledger.append(
            session, tenant_id=tenant.tenant_id, task_id=row.task_id, event_type=event,
            actor={**actor_of(tenant), "type": "human"}, action="approval.decide",
            inputs={"approval_id": approval_id, "action_hash": row.action_hash,
                    "decision": "approve" if approve else "reject", "note": body.note,
                    "on_behalf_of": (row.decisions[-1].get("on_behalf_of") if row.decisions else None),
                    "approvals_received": sum(1 for d in row.decisions if d["decision"] == "approve"),
                    "required_approvals": row.required_approvals},
            result=row.status if final else "pending_more_approvals")
        session.commit()
        return approval_svc.to_dict(row)
    except Exception as exc:
        raise http_error(exc) from exc


@router.post("/{approval_id}/approve")
def approve(approval_id: str, body: ApprovalDecide,
            session: Session = Depends(get_session),
            tenant: TenantContext = Depends(require("approvals.act")),
            container: AppContainer = Depends(get_container)):
    """Approve. Needs approval authority: a role that may decide, or an active
    delegation from someone who has it."""
    return _decide(approval_id, body, True, session, tenant, container)


@router.post("/{approval_id}/reject")
def reject(approval_id: str, body: ApprovalDecide,
           session: Session = Depends(get_session),
           tenant: TenantContext = Depends(require("approvals.act")),
           container: AppContainer = Depends(get_container)):
    return _decide(approval_id, body, False, session, tenant, container)
