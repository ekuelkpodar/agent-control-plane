"""Audit ledger endpoints: read, verify, evidence, export, checkpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.api.deps import get_container, get_session, require
from acp.api.routers._common import audit_admin
from acp.core.container import AppContainer
from acp.core.tenant import TenantContext
from acp.db.models import AuditCheckpoint, AuditEntry, Tenant
from acp.governance.audit import entry_to_dict

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("")
def list_audit(event_type: str | None = Query(default=None),
               task_id: str | None = Query(default=None),
               limit: int = Query(default=100, le=1000),
               session: Session = Depends(get_session),
               tenant: TenantContext = Depends(require("audit.read"))):
    q = select(AuditEntry).where(AuditEntry.tenant_id == tenant.tenant_id)
    if event_type:
        q = q.where(AuditEntry.event_type == event_type)
    if task_id:
        q = q.where(AuditEntry.task_id == task_id)
    rows = session.execute(q.order_by(AuditEntry.seq.desc()).limit(limit)).scalars().all()
    return {"items": [entry_to_dict(e) for e in rows]}


@router.get("/verify")
def verify_chain(session: Session = Depends(get_session),
                 tenant: TenantContext = Depends(require("audit.read")),
                 container: AppContainer = Depends(get_container)):
    """Recompute the tenant's chain and signatures, then compare it with the
    signed chain head and every published checkpoint."""
    return container.audit_ledger.verify(
        session, tenant.tenant_id, checkpoint_dir=container.settings.audit_checkpoint_dir)


@router.get("/keys")
def verification_keys(tenant: TenantContext = Depends(require("audit.read")),
                      container: AppContainer = Depends(get_container)):
    """Public keys (active + retired) for offline verification with acp-audit-verify."""
    ledger = container.audit_ledger
    return {"active_key_id": ledger.key_id, "algorithm": ledger.algorithm,
            "keys": ledger.keyring.public_keys()}


@router.get("/checkpoint")
def get_checkpoint(session: Session = Depends(get_session),
                   tenant: TenantContext = Depends(require("audit.read")),
                   container: AppContainer = Depends(get_container)):
    """The current signed chain head. Store it somewhere the service cannot
    rewrite; a later verify against it detects truncation or rollback."""
    cp = container.audit_ledger.checkpoint(session, tenant.tenant_id)
    published = session.execute(
        select(AuditCheckpoint).where(AuditCheckpoint.tenant_id == tenant.tenant_id)
        .order_by(AuditCheckpoint.entry_count.desc()).limit(1)).scalars().first()
    return {"current": cp, "last_published": None if published is None else {
        "entry_count": published.entry_count, "head_hash": published.head_hash,
        "sinks": published.sinks, "created_at": published.created_at.isoformat()}}


@router.post("/checkpoint", status_code=201)
def publish_checkpoint(session: Session = Depends(get_session),
                       tenant: TenantContext = Depends(require("audit.checkpoint")),
                       container: AppContainer = Depends(get_container)):
    cfg = container.settings
    out = container.audit_ledger.publish_checkpoint(
        session, tenant.tenant_id, directory=cfg.audit_checkpoint_dir,
        webhook_url=cfg.audit_checkpoint_webhook_url)
    session.commit()
    return {"published": out}


@router.get("/export")
def export_audit(session: Session = Depends(get_session),
                 tenant: TenantContext = Depends(require("audit.export")),
                 container: AppContainer = Depends(get_container)):
    """Whole chain as JSON Lines, oldest first, ending with the signed head.
    Verify offline: ``acp-audit-verify export.jsonl --keys keys.json``."""
    audit_admin(container, session, tenant, event_type="AuditExported", action="audit.export")
    session.commit()
    rows = session.execute(
        select(AuditEntry).where(AuditEntry.tenant_id == tenant.tenant_id)
        .order_by(AuditEntry.seq.asc())).scalars().all()
    head = container.audit_ledger.checkpoint(session, tenant.tenant_id)

    def gen():
        for r in rows:
            yield json.dumps({"type": "entry", **entry_to_dict(r)}, sort_keys=True) + "\n"
        yield json.dumps({"type": "head", **(head or {})}, sort_keys=True) + "\n"

    return StreamingResponse(gen(), media_type="application/x-ndjson")


@router.put("/legal-hold")
def set_legal_hold(engaged: bool = Query(...), reason: str = Query(default=""),
                   session: Session = Depends(get_session),
                   tenant: TenantContext = Depends(require("audit.legal_hold")),
                   container: AppContainer = Depends(get_container)):
    """While engaged, audit evidence cannot be erased or purged by retention."""
    row = session.get(Tenant, tenant.tenant_id)
    if row is None:
        row = Tenant(id=tenant.tenant_id, name=tenant.tenant_id)
        session.add(row)
    row.legal_hold = engaged
    audit_admin(container, session, tenant, event_type="LegalHoldChanged",
                action="audit.legal_hold", inputs={"engaged": engaged, "reason": reason},
                result="engaged" if engaged else "released")
    session.commit()
    return {"legal_hold": engaged}


@router.get("/{seq}")
def get_entry(seq: int, session: Session = Depends(get_session),
              tenant: TenantContext = Depends(require("audit.read"))):
    row = session.execute(
        select(AuditEntry).where(AuditEntry.seq == seq, AuditEntry.tenant_id == tenant.tenant_id)
    ).scalars().first()
    if row is None:
        raise HTTPException(404, "audit entry not found")
    return entry_to_dict(row)


@router.get("/{seq}/payload")
def get_payload(seq: int, session: Session = Depends(get_session),
                tenant: TenantContext = Depends(require("audit.read_payload")),
                container: AppContainer = Depends(get_container)):
    """Decrypted (already redacted) evidence for an entry. Access is itself audited."""
    out = container.audit_ledger.read_payload(session, tenant.tenant_id, seq)
    if out["status"] == "not_found":
        raise HTTPException(404, "audit entry not found")
    audit_admin(container, session, tenant, event_type="AuditEvidenceRead",
                action="audit.read_payload", inputs={"seq": seq}, result=out["status"])
    session.commit()
    return out


@router.delete("/{seq}/payload")
def erase_payload(seq: int, reason: str = Query(...),
                  session: Session = Depends(get_session),
                  tenant: TenantContext = Depends(require("audit.erase")),
                  container: AppContainer = Depends(get_container)):
    """Erase the evidence for one entry (e.g. a data-subject request). The
    ledger entry and its digest remain, so the chain still verifies."""
    hold = session.get(Tenant, tenant.tenant_id)
    if hold is not None and hold.legal_hold:
        audit_admin(container, session, tenant, event_type="PermissionDenied",
                    action="audit.erase", inputs={"seq": seq, "reason": "legal hold"},
                    result="denied")
        session.commit()
        raise HTTPException(409, "tenant is under legal hold; evidence cannot be erased")
    erased = container.audit_ledger.erase_payload(session, tenant.tenant_id, seq)
    audit_admin(container, session, tenant, event_type="AuditEvidenceErased",
                action="audit.erase", inputs={"seq": seq, "reason": reason},
                result="erased" if erased else "absent")
    session.commit()
    return {"seq": seq, "erased": erased}
