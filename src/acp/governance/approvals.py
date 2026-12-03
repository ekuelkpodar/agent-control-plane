"""Approvals: human-in-the-loop state machine (requested -> approved|rejected|expired).

* Timeout == DENY (never auto-approve); expiry is swept on every read/decision.
* The approver is the authenticated caller, never a name in the request body.
* The requester can never approve their own request (separation of duties).
* ``required_approvals`` distinct approvers must approve; one rejection rejects.
* ``action_hash`` binds the approval to exactly what was shown to the approver;
  execution re-computes it and refuses on mismatch.
"""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.core.errors import InvalidTransition, NotFound, PolicyDenied
from acp.core.utils import digest, new_id, utcnow
from acp.db.models import Approval, ApprovalDelegation
from acp.state import APPROVAL_LIFECYCLE, transition


def action_hash(action: dict) -> str:
    """Digest of the approved artifact (plan or tool call)."""
    return digest(action)


def create_approval(
    session: Session,
    *,
    tenant_id: str,
    task_id: str | None,
    action_summary: str,
    action_detail: dict,
    risk_score: float,
    risk_level: str,
    reasons: list[str],
    ttl_seconds: int,
    requested_by: str = "",
    bound_action: dict | None = None,
    required_approvals: int = 1,
) -> Approval:
    row = Approval(
        id=new_id(), tenant_id=tenant_id, task_id=task_id, action_summary=action_summary,
        action_detail=action_detail, risk_score=risk_score, risk_level=risk_level,
        reasons=reasons, status="requested",
        expires_at=utcnow() + timedelta(seconds=ttl_seconds),
        requested_by=requested_by,
        action_hash=action_hash(bound_action if bound_action is not None else action_detail),
        required_approvals=max(1, required_approvals), decisions=[],
    )
    session.add(row)
    session.flush()
    return row


def get_approval(session: Session, tenant_id: str, approval_id: str) -> Approval:
    row = session.execute(
        select(Approval).where(Approval.id == approval_id, Approval.tenant_id == tenant_id)
    ).scalars().first()
    if row is None:
        raise NotFound("approval not found")
    return row


def sweep_expired(session: Session, tenant_id: str) -> list[Approval]:
    """Mark expired approvals; returns them so callers can deny the tasks (fail closed)."""
    rows = session.execute(
        select(Approval).where(
            Approval.tenant_id == tenant_id,
            Approval.status == "requested",
            Approval.expires_at <= utcnow(),
        )
    ).scalars().all()
    for row in rows:
        transition(APPROVAL_LIFECYCLE, row.status, "expired", what="approval")
        row.status = "expired"
    if rows:
        session.flush()
    return list(rows)


_RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
MAX_DELEGATION_DAYS = 30


def create_delegation(session: Session, *, tenant_id: str, delegator: str, delegator_role: str,
                      delegate: str, expires_in_hours: float, max_risk_level: str = "critical",
                      reason: str = "", starts_at=None) -> ApprovalDelegation:
    """``delegator`` (who must hold approval authority; the caller checks that)
    lends it to ``delegate`` until expiry."""
    if delegate == delegator:
        raise PolicyDenied("cannot delegate approval authority to yourself")
    if max_risk_level not in _RISK_ORDER:
        raise ValueError(f"unknown risk level: {max_risk_level}")
    if not 0 < expires_in_hours <= MAX_DELEGATION_DAYS * 24:
        raise ValueError(f"delegation must expire within {MAX_DELEGATION_DAYS} days")
    start = starts_at or utcnow()
    row = ApprovalDelegation(
        id=new_id(), tenant_id=tenant_id, delegator=delegator, delegator_role=delegator_role,
        delegate=delegate, max_risk_level=max_risk_level, reason=reason,
        starts_at=start, expires_at=start + timedelta(hours=expires_in_hours))
    session.add(row)
    session.flush()
    return row


def active_delegations(session: Session, tenant_id: str, delegate: str) -> list[ApprovalDelegation]:
    now = utcnow()
    return list(session.execute(
        select(ApprovalDelegation).where(
            ApprovalDelegation.tenant_id == tenant_id, ApprovalDelegation.delegate == delegate,
            ApprovalDelegation.revoked_at.is_(None), ApprovalDelegation.starts_at <= now,
            ApprovalDelegation.expires_at > now)
        .order_by(ApprovalDelegation.created_at)).scalars().all())


def delegation_for(session: Session, tenant_id: str, delegate: str,
                   approval: Approval) -> ApprovalDelegation | None:
    """A delegation that lets ``delegate`` decide this approval, if any."""
    level = _RISK_ORDER.get(approval.risk_level, 3)
    for d in active_delegations(session, tenant_id, delegate):
        if level <= _RISK_ORDER.get(d.max_risk_level, 0) and d.delegator != approval.requested_by:
            return d
    return None


def delegation_to_dict(row: ApprovalDelegation) -> dict:
    return {"id": row.id, "delegator": row.delegator, "delegate": row.delegate,
            "max_risk_level": row.max_risk_level, "reason": row.reason,
            "starts_at": row.starts_at.isoformat(), "expires_at": row.expires_at.isoformat(),
            "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None}


def due_for_escalation(session: Session, after_seconds: int) -> list[Approval]:
    """Open approvals that have waited longer than the threshold and have not
    been escalated yet. Spans tenants (worker job)."""
    cutoff = utcnow() - timedelta(seconds=after_seconds)
    return list(session.execute(
        select(Approval).where(Approval.status == "requested", Approval.escalated_at.is_(None),
                               Approval.requested_at <= cutoff, Approval.expires_at > utcnow())
    ).scalars().all())


def decide(session: Session, *, tenant_id: str, approval_id: str, approve: bool,
           decided_by: str, note: str | None = None, role: str = "",
           auth_method: str = "", allow_self_approval: bool = False,
           has_authority: bool = True) -> Approval:
    """Record one authenticated approver's decision.

    ``decided_by`` must be the authenticated principal. ``has_authority`` says
    whether their own role may decide; if not, an active approval delegation
    covering this request is required and the decision is recorded as made on
    the delegator's behalf. Raises PolicyDenied for self-approval and for a
    second decision by (or on behalf of) the same approver."""
    sweep_expired(session, tenant_id)  # expiry is checked first: timeout == DENY
    row = session.execute(
        select(Approval).where(Approval.id == approval_id, Approval.tenant_id == tenant_id)
        .with_for_update()
    ).scalars().first()
    if row is None:
        raise NotFound("approval not found")
    if row.status == "expired":
        raise InvalidTransition("approval expired: timeout == DENY (never auto-approve)")
    if row.status != "requested":
        raise InvalidTransition(f"approval already {row.status}")
    if not allow_self_approval and row.requested_by and decided_by == row.requested_by:
        raise PolicyDenied("separation of duties: the requester cannot decide their own approval")
    on_behalf_of = None
    if not has_authority:
        delegation = delegation_for(session, tenant_id, decided_by, row)
        if delegation is None:
            raise PolicyDenied("no approval authority: role may not decide approvals and no "
                               "active delegation covers this request")
        on_behalf_of = delegation.delegator
    decisions = list(row.decisions or [])
    # One vote per source of authority: a delegate cannot add a second vote
    # for someone who already decided, nor the reverse.
    used = {d["principal"] for d in decisions} | {
        d["on_behalf_of"] for d in decisions if d.get("on_behalf_of")}
    if decided_by in used or (on_behalf_of and on_behalf_of in used):
        raise PolicyDenied("this approver has already decided; a different approver is required")
    now = utcnow()
    decision = {"principal": decided_by, "role": role, "auth_method": auth_method,
                "decision": "approve" if approve else "reject",
                "note": note, "at": now.isoformat()}
    if on_behalf_of:
        decision["on_behalf_of"] = on_behalf_of
        decision["delegation_id"] = delegation.id
    decisions.append(decision)
    row.decisions = decisions
    approvals = sum(1 for d in decisions if d["decision"] == "approve")
    target = None
    if not approve:
        target = "rejected"
    elif approvals >= row.required_approvals:
        target = "approved"
    if target:
        transition(APPROVAL_LIFECYCLE, row.status, target, what="approval")
        row.status = target
        row.decided_by = ", ".join(d["principal"] for d in decisions)
        row.decided_at = now
        row.note = note
    session.flush()
    return row


def to_dict(row: Approval) -> dict:
    detail = row.action_detail or {}
    decisions = row.decisions or []
    return {
        "id": row.id, "task_id": row.task_id, "action_summary": row.action_summary,
        "risk_score": row.risk_score, "risk_level": row.risk_level, "reasons": row.reasons,
        # Policy-decision evidence: what the PDP decided and which policy
        # version decided it (pinned reference for auditors).
        "policy_decision": detail.get("policy_decision"),
        "policy_version_hash": detail.get("policy_version_hash"),
        "status": row.status, "requested_at": row.requested_at.isoformat(),
        "requested_by": row.requested_by,
        "expires_at": row.expires_at.isoformat(),
        "action_hash": row.action_hash,
        "required_approvals": row.required_approvals,
        "approvals_received": sum(1 for d in decisions if d["decision"] == "approve"),
        "decisions": decisions,
        "escalated_at": row.escalated_at.isoformat() if row.escalated_at else None,
        "escalation_level": row.escalation_level,
        "decided_by": row.decided_by,
        "decided_at": row.decided_at.isoformat() if row.decided_at else None,
    }
