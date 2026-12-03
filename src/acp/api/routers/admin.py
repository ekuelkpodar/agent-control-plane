"""Administration: identity, API keys, tenant policy, kill switches, posture."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.api.deps import get_container, get_session, require
from acp.api.routers._common import audit_admin, http_error
from acp.api.schemas import ApiKeyCreate, KillSwitch, PolicyPut
from acp.core.container import AppContainer
from acp.core.tenant import TenantContext
from acp.core.utils import utcnow
from acp.db.models import ApiKey, PolicyBundle
from acp.governance import killswitch, policy_store
from acp.governance.permissions import ROLE_PERMISSIONS, ROLE_RANK, ROLES, role_allows
from acp.identity import create_api_key

router = APIRouter(tags=["admin"])


@router.get("/whoami")
def whoami(tenant: TenantContext = Depends(require("ops.read"))):
    """The identity the control plane derived from your credential."""
    return {"tenant_id": tenant.tenant_id, "principal": tenant.principal, "role": tenant.role,
            "auth_method": tenant.auth_method,
            "permissions": sorted(ROLE_PERMISSIONS.get(tenant.role, set()))}


# ---------------------------------------------------------------- API keys

def _key_dict(row: ApiKey) -> dict:
    return {"id": row.id, "tenant_id": row.tenant_id, "principal": row.principal,
            "role": row.role, "description": row.description, "created_by": row.created_by,
            "created_at": row.created_at.isoformat(),
            "expires_at": row.expires_at.isoformat() if row.expires_at else None,
            "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
            "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None}


@router.post("/api-keys", status_code=201)
def create_key(body: ApiKeyCreate, session: Session = Depends(get_session),
               tenant: TenantContext = Depends(require("apikeys.manage")),
               container: AppContainer = Depends(get_container)):
    """Mint a credential for one principal with one role. The secret is
    returned once. Nobody can mint a role stronger than their own."""
    if body.role not in ROLES:
        raise HTTPException(400, f"role must be one of {', '.join(ROLES)}")
    if ROLE_RANK[body.role] > ROLE_RANK[tenant.role]:
        raise HTTPException(403, "cannot mint a credential stronger than your own role")
    target_tenant = tenant.tenant_id
    if body.tenant_id and body.tenant_id != tenant.tenant_id:
        if tenant.role != "platform_admin":
            raise HTTPException(403, "only platform_admin may mint keys for another tenant")
        target_tenant = body.tenant_id
    row, plaintext = create_api_key(
        session, tenant_id=target_tenant, principal=body.principal, role=body.role,
        created_by=tenant.principal, description=body.description, ttl_days=body.ttl_days)
    audit_admin(container, session, tenant, event_type="ApiKeyCreated", action="apikey.create",
                inputs={"key_id": row.id, "for_principal": row.principal, "role": row.role,
                        "for_tenant": target_tenant})
    session.commit()
    return {**_key_dict(row), "api_key": plaintext}


@router.get("/api-keys")
def list_keys(session: Session = Depends(get_session),
              tenant: TenantContext = Depends(require("apikeys.read"))):
    rows = session.execute(
        select(ApiKey).where(ApiKey.tenant_id == tenant.tenant_id).order_by(ApiKey.created_at)
    ).scalars().all()
    return {"items": [_key_dict(r) for r in rows]}


@router.delete("/api-keys/{key_id}")
def revoke_key(key_id: str, session: Session = Depends(get_session),
               tenant: TenantContext = Depends(require("apikeys.manage")),
               container: AppContainer = Depends(get_container)):
    row = session.execute(
        select(ApiKey).where(ApiKey.id == key_id, ApiKey.tenant_id == tenant.tenant_id)
    ).scalars().first()
    if row is None:
        raise HTTPException(404, "API key not found")
    if row.revoked_at is None:
        row.revoked_at = utcnow()
    audit_admin(container, session, tenant, event_type="ApiKeyRevoked", action="apikey.revoke",
                inputs={"key_id": key_id, "for_principal": row.principal})
    session.commit()
    return _key_dict(row)


# ---------------------------------------------------------------- tenant policy

def _policy_dict(row: PolicyBundle) -> dict:
    return {"id": row.id, "name": row.name, "version": row.version, "content": row.content,
            "bundle_hash": row.bundle_hash, "mode": row.mode, "created_by": row.created_by,
            "sealed_by_key": (row.integrity_sig or "").partition(":")[0] or None,
            "created_at": row.created_at.isoformat()}


@router.get("/policies")
def get_policy(session: Session = Depends(get_session),
               tenant: TenantContext = Depends(require("policies.read")),
               container: AppContainer = Depends(get_container)):
    rows = session.execute(
        select(PolicyBundle).where(PolicyBundle.tenant_id == tenant.tenant_id)
        .order_by(PolicyBundle.version.desc())).scalars().all()
    current = next((r for r in rows if r.mode == "active"), None)
    cand = policy_store.shadow(session, container.sealer, tenant.tenant_id)
    return {"current": _policy_dict(current) if current else None,
            "current_intact": policy_store.intact(container.sealer, current) if current else None,
            "shadow": _policy_dict(cand) if cand else None,
            "history": [{"version": r.version, "bundle_hash": r.bundle_hash, "mode": r.mode,
                         "created_by": r.created_by, "created_at": r.created_at.isoformat()}
                        for r in rows]}


@router.put("/policies")
def put_policy(body: PolicyPut, session: Session = Depends(get_session),
               tenant: TenantContext = Depends(require("policies.manage")),
               container: AppContainer = Depends(get_container)):
    """Publish a new version of the tenant policy (tool allow/deny lists,
    approval thresholds, max risk level). ``mode: "shadow"`` publishes a
    candidate that is evaluated alongside the active policy and never enforced.
    Versions are sealed; the content and its hash are recorded in the ledger."""
    try:
        row = policy_store.publish(session, container.sealer, tenant_id=tenant.tenant_id,
                                   name=body.name, content=body.content,
                                   created_by=tenant.principal, mode=body.mode)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit_admin(container, session, tenant,
                event_type="PolicyChanged" if row.mode == "active" else "PolicyShadowPublished",
                action="policy.publish",
                inputs={"version": row.version, "bundle_hash": row.bundle_hash,
                        "mode": row.mode, "content": body.content})
    session.commit()
    return _policy_dict(row)


@router.get("/policies/shadow/report")
def shadow_report(limit: int = 5000, session: Session = Depends(get_session),
                  tenant: TenantContext = Depends(require("policies.read"))):
    """How the shadowed policy would have decided, over the most recent
    ``limit`` policy evaluations that carried a shadow result."""
    from acp.db.models import AuditEntry

    rows = session.execute(
        select(AuditEntry).where(AuditEntry.tenant_id == tenant.tenant_id,
                                 AuditEntry.event_type == "PolicyEvaluated")
        .order_by(AuditEntry.seq.desc()).limit(max(1, min(limit, 50000)))).scalars().all()
    report: dict = {}
    for row in rows:
        shadowed = (row.policy or {}).get("shadow")
        if not shadowed:
            continue
        for source in ("tenant_policy", "engine"):
            cand = shadowed.get(source)
            if not cand:
                continue
            key = (f"tenant_policy v{cand.get('version')}" if source == "tenant_policy"
                   else f"engine {str(cand.get('version_hash'))[:12]}")
            agg = report.setdefault(key, {"evaluated": 0, "diverged": 0, "errors": 0,
                                          "transitions": {}, "examples": []})
            agg["evaluated"] += 1
            if "error" in cand:
                agg["errors"] += 1
            elif cand.get("diverges"):
                agg["diverged"] += 1
                t = f"{shadowed.get('enforced')} -> {cand.get('decision')}"
                agg["transitions"][t] = agg["transitions"].get(t, 0) + 1
                if len(agg["examples"]) < 10:
                    agg["examples"].append({"audit_seq": row.seq, "action": row.action,
                                            "transition": t, "reasons": cand.get("reasons")})
    return {"candidates": report}


@router.post("/policies/shadow/promote")
def promote_shadow(session: Session = Depends(get_session),
                   tenant: TenantContext = Depends(require("policies.manage")),
                   container: AppContainer = Depends(get_container)):
    """Make the shadow candidate the enforced policy (as a new sealed version)."""
    cand = policy_store.shadow(session, container.sealer, tenant.tenant_id)
    if cand is None:
        raise HTTPException(404, "no shadow policy to promote")
    row = policy_store.publish(session, container.sealer, tenant_id=tenant.tenant_id,
                               name=cand.name, content=dict(cand.content),
                               created_by=tenant.principal)
    audit_admin(container, session, tenant, event_type="PolicyChanged", action="policy.promote",
                inputs={"version": row.version, "bundle_hash": row.bundle_hash,
                        "promoted_from_shadow_version": cand.version, "content": row.content})
    session.commit()
    return _policy_dict(row)


@router.delete("/policies/shadow")
def discard_shadow(session: Session = Depends(get_session),
                   tenant: TenantContext = Depends(require("policies.manage")),
                   container: AppContainer = Depends(get_container)):
    cand = policy_store.discard_shadow(session, container.sealer, tenant.tenant_id)
    if cand is None:
        raise HTTPException(404, "no shadow policy")
    audit_admin(container, session, tenant, event_type="PolicyShadowDiscarded",
                action="policy.shadow.discard", inputs={"version": cand.version})
    session.commit()
    return {"discarded_version": cand.version}


# ---------------------------------------------------------------- kill switches

@router.get("/killswitch")
def killswitch_status(session: Session = Depends(get_session),
                      tenant: TenantContext = Depends(require("killswitch.read"))):
    return killswitch.status(session, tenant.tenant_id)


@router.post("/killswitch")
def set_killswitch(body: KillSwitch, session: Session = Depends(get_session),
                   tenant: TenantContext = Depends(require("killswitch.agent")),
                   container: AppContainer = Depends(get_container)):
    """Engage or release a stop. scope=agent suspends one agent, scope=tenant
    stops every task and tool call of the tenant, scope=global stops the fleet
    (platform_admin). Effective at the next decision on every replica."""
    if body.scope not in ("global", "tenant", "agent"):
        raise HTTPException(400, "scope must be global|tenant|agent")
    if not role_allows(tenant.role, f"killswitch.{body.scope}"):
        audit_admin(container, session, tenant, event_type="PermissionDenied",
                    action=f"killswitch.{body.scope}", result="denied")
        session.commit()
        raise HTTPException(403, f"role {tenant.role!r} may not use the {body.scope} kill switch")
    try:
        if body.scope == "global":
            killswitch.set_global(session, body.engaged, body.reason, tenant.principal)
        elif body.scope == "tenant":
            killswitch.set_tenant(session, tenant.tenant_id, body.engaged, body.reason)
        else:
            if not body.agent_id:
                raise HTTPException(400, "agent_id is required for scope=agent")
            killswitch.set_agent(session, container.sealer, tenant.tenant_id,
                                 body.agent_id, body.engaged)
        audit_admin(container, session, tenant, event_type="KillSwitchChanged",
                    action=f"killswitch.{body.scope}",
                    inputs={"engaged": body.engaged, "agent_id": body.agent_id,
                            "reason": body.reason},
                    result="engaged" if body.engaged else "released")
        session.commit()
    except HTTPException:
        raise
    except Exception as exc:
        raise http_error(exc) from exc
    return {"scope": body.scope, "engaged": body.engaged,
            **killswitch.status(session, tenant.tenant_id)}


# ---------------------------------------------------------------- posture

@router.get("/admin/posture")
def security_posture(tenant: TenantContext = Depends(require("platform.posture")),
                     container: AppContainer = Depends(get_container)):
    """Effective security configuration and any development defaults in use."""
    cfg = container.settings
    return {
        "environment": cfg.environment,
        "findings": container.posture_findings,
        "policy_engine": type(container.policy_engine).__name__,
        "policy_version_hash": container.policy_engine.version_hash(),
        "secret_broker": type(container.secret_broker).__name__,
        "database": cfg.database_url.split(":", 1)[0],
        "event_bus": type(container.event_bus).__name__,
        "oidc_enabled": bool(cfg.oidc_issuer),
        "bootstrap_key_enabled": cfg.bootstrap_key_enabled,
        "ledger_key_id": container.audit_ledger.key_id,
        "delegation_key_id": container.delegation_issuer.key_id,
        "checkpoint_sinks": [k for k, v in (("directory", cfg.audit_checkpoint_dir),
                                            ("webhook", cfg.audit_checkpoint_webhook_url)) if v],
    }
