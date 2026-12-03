"""Approvals (HITL) endpoints. The approver is always the authenticated caller."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.api.deps import get_container, get_session, require
from acp.api.routers._common import actor_of, http_error
from acp.api.schemas import ApprovalDecide
from acp.core.container import AppContainer
from acp.core.errors import PolicyDenied
from acp.core.tenant import TenantContext
from acp.db.models import Approval
from acp.governance import approvals as approval_svc

router = APIRouter(prefix="/approvals", tags=["approvals"])


@router.get("")
def list_approvals(status: str | None = Query(default=None),
                   task_id: str | None = Query(default=None),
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
    rows = session.execute(q.order_by(Approval.requested_at.desc())).scalars().all()
    session.commit()
    return {"items": [approval_svc.to_dict(a) for a in rows]}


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
    try:
        try:
            row = approval_svc.decide(
                session, tenant_id=tenant.tenant_id, approval_id=approval_id, approve=approve,
                decided_by=tenant.principal, note=body.note, role=tenant.role,
                auth_method=tenant.auth_method,
                allow_self_approval=container.settings.allow_self_approval)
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
            tenant: TenantContext = Depends(require("approvals.decide")),
            container: AppContainer = Depends(get_container)):
    return _decide(approval_id, body, True, session, tenant, container)


@router.post("/{approval_id}/reject")
def reject(approval_id: str, body: ApprovalDecide,
           session: Session = Depends(get_session),
           tenant: TenantContext = Depends(require("approvals.decide")),
           container: AppContainer = Depends(get_container)):
    return _decide(approval_id, body, False, session, tenant, container)
