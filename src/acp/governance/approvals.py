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
from acp.db.models import Approval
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


def decide(session: Session, *, tenant_id: str, approval_id: str, approve: bool,
           decided_by: str, note: str | None = None, role: str = "",
           auth_method: str = "", allow_self_approval: bool = False) -> Approval:
    """Record one authenticated approver's decision.

    ``decided_by`` must be the authenticated principal. Raises PolicyDenied for
    self-approval and for a second decision by the same approver."""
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
    decisions = list(row.decisions or [])
    if any(d["principal"] == decided_by for d in decisions):
        raise PolicyDenied("this approver has already decided; a different approver is required")
    now = utcnow()
    decisions.append({"principal": decided_by, "role": role, "auth_method": auth_method,
                      "decision": "approve" if approve else "reject",
                      "note": note, "at": now.isoformat()})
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
        "decided_by": row.decided_by,
        "decided_at": row.decided_at.isoformat() if row.decided_at else None,
    }
