"""SAML 2.0 Web SSO: assertion consumer service and SP metadata.

These two routes are reached without a bearer credential (the signed
assertion is the credential). A verified assertion is exchanged for a
short-lived API key bound to the asserted principal, tenant and role.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.exc import IntegrityError

from acp.api.deps import get_container
from acp.core.container import AppContainer
from acp.core.utils import utcnow
from acp.db import bind_tenant
from acp.db.models import SamlAssertionSeen
from acp.identity import (
    SAML_SESSION_ISSUER,
    create_api_key,
    parse_role_map,
    provisioned_user,
    saml,
    scim_roles,
    strongest_role,
)

log = logging.getLogger(__name__)
router = APIRouter(prefix="/sso/saml", tags=["sso"])
MAX_FORM_BYTES = 512 * 1024


def _configured(cfg) -> None:
    if not (cfg.saml_idp_entity_id and cfg.saml_idp_cert_file and cfg.saml_sp_entity_id
            and cfg.saml_acs_url):
        raise HTTPException(404, "SAML is not configured")


@router.get("/metadata")
def metadata(container: AppContainer = Depends(get_container)):
    cfg = container.settings
    _configured(cfg)
    return Response(saml.sp_metadata(cfg.saml_sp_entity_id, cfg.saml_acs_url),
                    media_type="application/samlmetadata+xml")


@router.post("/acs")
async def assertion_consumer_service(request: Request,
                                     container: AppContainer = Depends(get_container)):
    cfg = container.settings
    _configured(cfg)
    raw = await request.body()
    if len(raw) > MAX_FORM_BYTES:
        raise HTTPException(413, "request too large")
    form = parse_qs(raw.decode("ascii", errors="replace"))
    response_b64 = (form.get("SAMLResponse") or [""])[0]
    if not response_b64:
        raise HTTPException(400, "SAMLResponse form field is required")
    try:
        keys = saml.load_certificates(Path(cfg.saml_idp_cert_file).read_bytes())
        identity = saml.verify_response(
            response_b64, idp_keys=keys, idp_entity_id=cfg.saml_idp_entity_id,
            sp_entity_id=cfg.saml_sp_entity_id, acs_url=cfg.saml_acs_url,
            clock_skew_seconds=cfg.saml_clock_skew_seconds)
    except (saml.SamlError, OSError, ValueError) as exc:
        # The reason is logged, not returned: it would help someone probing the verifier.
        log.warning("SAML response rejected: %s", exc)
        raise HTTPException(401, "SAML response rejected") from None

    tenant_id = (identity.attributes.get(cfg.saml_tenant_attribute) or [""])[0] \
        or cfg.saml_default_tenant
    if not tenant_id:
        raise HTTPException(403, "assertion names no tenant")
    refusal = getattr(request.app.state, "residency", None)
    if refusal is not None and refusal.refusal(tenant_id):
        raise HTTPException(421, refusal.refusal(tenant_id))

    now = utcnow()
    expires = now + timedelta(minutes=cfg.saml_session_minutes)
    if identity.session_not_on_or_after:
        expires = min(expires, identity.session_not_on_or_after)
    with container.session() as session:
        bind_tenant(session, tenant_id)
        # One-time use: the primary key makes a concurrent replay lose the race.
        session.add(SamlAssertionSeen(
            assertion_id=f"{identity.issuer}|{identity.assertion_id}"[:256],
            expires_at=identity.not_on_or_after + timedelta(
                seconds=cfg.saml_clock_skew_seconds)))
        try:
            session.flush()
        except IntegrityError:
            session.rollback()
            log.warning("SAML assertion replayed: %s", identity.assertion_id)
            raise HTTPException(401, "SAML response rejected") from None

        names = list(identity.attributes.get(cfg.saml_roles_attribute) or [])
        user = provisioned_user(session, tenant_id, identity.name_id)
        if cfg.scim_enforced:
            if user is None or not user.active:
                session.rollback()
                raise HTTPException(403, "user is not provisioned or is deactivated (SCIM)")
        role = strongest_role(names, parse_role_map(cfg.saml_role_map))
        if user is not None and user.active:
            from_groups = strongest_role(scim_roles(session, cfg, tenant_id, user.id), {})
            role = strongest_role([r for r in (role, from_groups) if r], {})
        if role is None:
            session.rollback()
            raise HTTPException(403, "assertion carries no role recognised by the control plane")

        row, plaintext = create_api_key(
            session, tenant_id=tenant_id, principal=identity.name_id, role=role,
            created_by=SAML_SESSION_ISSUER, description="SAML SSO session")
        row.expires_at = expires
        container.audit_ledger.append(
            session, tenant_id=tenant_id, event_type="SsoLogin",
            actor={"type": "saml", "principal": identity.name_id, "role": role},
            action="sso.saml.login",
            inputs={"assertion_id": identity.assertion_id, "issuer": identity.issuer,
                    "key_id": row.id, "expires_at": expires.isoformat()}, result="ok")
        session.commit()
        body = {"api_key": plaintext, "token_type": "Bearer", "principal": identity.name_id,
                "tenant_id": tenant_id, "role": role, "expires_at": expires.isoformat() + "Z"}
    return JSONResponse(body, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})
