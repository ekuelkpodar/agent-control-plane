"""Tenant policy bundles: sealed, versioned, with a shadow slot.

* Every bundle is signed when published (same key and key ring as the registry
  seals) and the signature is checked each time it is loaded. A bundle changed
  in the database without going through the API fails the check and every
  decision that depends on it is denied.
* A bundle published in ``shadow`` mode is evaluated next to the active one
  and never enforced. Differences are recorded on each ``PolicyEvaluated``
  audit entry, so a change can be measured against real traffic before it is
  promoted.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.core.errors import PolicyDenied
from acp.core.utils import canonical_json, digest, new_id
from acp.db.models import PolicyBundle


def material(row: PolicyBundle) -> dict:
    return {"kind": "policy_bundle", "id": row.id, "tenant_id": row.tenant_id, "name": row.name,
            "version": row.version, "bundle_hash": row.bundle_hash, "mode": row.mode}


def seal(sealer, row: PolicyBundle) -> None:
    row.bundle_hash = digest(row.content)
    row.integrity_sig = sealer._seal(material(row))


def intact(sealer, row: PolicyBundle) -> bool:
    return (row.bundle_hash == digest(row.content)
            and sealer._check(material(row), row.integrity_sig))


def _latest(session: Session, tenant_id: str, mode: str) -> PolicyBundle | None:
    return session.execute(
        select(PolicyBundle).where(PolicyBundle.tenant_id == tenant_id, PolicyBundle.mode == mode)
        .order_by(PolicyBundle.version.desc()).limit(1)).scalars().first()


def publish(session: Session, sealer, *, tenant_id: str, name: str, content: dict,
            created_by: str, mode: str = "active") -> PolicyBundle:
    if mode not in ("active", "shadow"):
        raise ValueError("mode must be 'active' or 'shadow'")
    latest = session.execute(
        select(PolicyBundle.version).where(PolicyBundle.tenant_id == tenant_id)
        .order_by(PolicyBundle.version.desc()).limit(1)).scalar_one_or_none()
    row = PolicyBundle(id=new_id(), tenant_id=tenant_id, name=name, version=(latest or 0) + 1,
                       content=content, bundle_hash=digest(content), created_by=created_by,
                       mode=mode)
    seal(sealer, row)
    session.add(row)
    session.flush()
    return row


def active(session: Session, sealer, tenant_id: str) -> PolicyBundle | None:
    """The enforced bundle. Raises PolicyDenied if its seal does not verify."""
    row = _latest(session, tenant_id, "active")
    if row is not None and sealer is not None and not intact(sealer, row):
        raise PolicyDenied(
            f"tenant policy bundle v{row.version} failed its integrity check "
            "(changed outside the API, or sealed with an unknown key); failing closed")
    return row


def shadow(session: Session, sealer, tenant_id: str) -> PolicyBundle | None:
    """The shadow candidate, if one was published after the active bundle. A
    candidate that fails its seal is ignored (it is never enforced anyway)."""
    cand = _latest(session, tenant_id, "shadow")
    if cand is None:
        return None
    current = _latest(session, tenant_id, "active")
    if current is not None and current.version > cand.version:
        return None
    if sealer is not None and not intact(sealer, cand):
        return None
    return cand


def discard_shadow(session: Session, sealer, tenant_id: str) -> PolicyBundle | None:
    cand = _latest(session, tenant_id, "shadow")
    if cand is None:
        return None
    cand.mode = "discarded"
    seal(sealer, cand)
    session.flush()
    return cand


def reseal_all(session: Session, sealer) -> int:
    """Seal bundles that carry no seal (written before sealing existed, or
    imported). An explicit operator action: it vouches for the current
    database content."""
    rows = session.execute(select(PolicyBundle).where(PolicyBundle.integrity_sig == "")).scalars().all()
    for row in rows:
        seal(sealer, row)
    session.flush()
    return len(rows)


def content_hash(content: dict) -> str:
    return digest(canonical_json(content))


def shadow_evaluate(engine, shadow_engine, ctx: dict, decision, shadow_row) -> dict | None:
    """Evaluate the candidates that are not enforced. Returns the record stored
    under ``policy.shadow`` in the audit entry, or None if nothing is shadowed.
    Never raises: a broken candidate must not affect the enforced decision."""
    out: dict = {}
    if shadow_row is not None:
        try:
            alt = engine.evaluate({**ctx, "tenant_policy": dict(shadow_row.content)})
            out["tenant_policy"] = {"version": shadow_row.version,
                                    "bundle_hash": shadow_row.bundle_hash,
                                    "decision": alt.decision, "reasons": alt.reasons,
                                    "diverges": alt.decision != decision.decision}
        except Exception as exc:
            out["tenant_policy"] = {"version": shadow_row.version, "error": str(exc)}
    if shadow_engine is not None:
        try:
            alt = shadow_engine.evaluate(ctx)
            out["engine"] = {"version_hash": alt.policy_version_hash, "decision": alt.decision,
                             "reasons": alt.reasons, "refs": alt.policy_refs,
                             "diverges": alt.decision != decision.decision}
        except Exception as exc:
            out["engine"] = {"error": str(exc)}
    if not out:
        return None
    out["enforced"] = decision.decision
    out["diverges"] = any(v.get("diverges") for v in out.values() if isinstance(v, dict))
    return out
