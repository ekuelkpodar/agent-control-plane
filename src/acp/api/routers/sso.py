"""SAML 2.0 Web SSO: login redirect, assertion consumer service, SP metadata.

These routes are reached without a bearer credential (the signed
assertion is the credential). A verified assertion is exchanged for a
short-lived API key bound to the asserted principal, tenant and role.
"""

from __future__ import annotations

import base64
import hmac
import logging
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy import delete, select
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


def _slo_url(cfg) -> str:
    if cfg.saml_slo_url:
        return cfg.saml_slo_url
    return cfg.saml_acs_url[:-len("/acs")] + "/slo" if cfg.saml_acs_url.endswith("/acs") else ""


def _sp_key(cfg):
    return saml.load_private_key(Path(cfg.saml_sp_key_file).read_bytes()) \
        if cfg.saml_sp_key_file else None


def _end_sessions(container: AppContainer, principal: str, reason: str,
                  only_key_id: str | None = None) -> int:
    """Revoke the SAML sessions of ``principal`` (all of them, or one) and
    record it in each tenant's ledger."""
    from acp.db.models import ApiKey

    with container.session() as session:
        q = select(ApiKey).where(ApiKey.principal == principal,
                                 ApiKey.created_by == SAML_SESSION_ISSUER,
                                 ApiKey.revoked_at.is_(None))
        if only_key_id:
            q = q.where(ApiKey.id == only_key_id)
        keys = session.execute(q).scalars().all()
        by_tenant: dict[str, list[str]] = {}
        for key in keys:
            key.revoked_at = utcnow()
            by_tenant.setdefault(key.tenant_id, []).append(key.id)
        session.flush()
        for tenant_id, ids in by_tenant.items():
            bind_tenant(session, tenant_id)
            container.audit_ledger.append(
                session, tenant_id=tenant_id, event_type="SsoLogout",
                actor={"type": "saml", "principal": principal}, action="sso.saml.logout",
                inputs={"reason": reason, "key_ids": ids}, result="ok")
        session.commit()
        return len(keys)


@router.post("/slo")
async def single_logout(request: Request, container: AppContainer = Depends(get_container)):
    """IdP-initiated single logout (HTTP-POST binding): a signed LogoutRequest
    ends every SAML session of the named user here."""
    cfg = container.settings
    _configured(cfg)
    slo_url = _slo_url(cfg)
    if not slo_url:
        raise HTTPException(404, "SAML single logout is not configured")
    raw = await request.body()
    if len(raw) > MAX_FORM_BYTES:
        raise HTTPException(413, "request too large")
    form = parse_qs(raw.decode("ascii", errors="replace"))
    request_b64 = (form.get("SAMLRequest") or [""])[0]
    if not request_b64:
        raise HTTPException(400, "SAMLRequest form field is required")
    try:
        keys = saml.load_certificates(Path(cfg.saml_idp_cert_file).read_bytes())
        logout = saml.verify_logout_request(
            request_b64, idp_keys=keys, idp_entity_id=cfg.saml_idp_entity_id, slo_url=slo_url,
            clock_skew_seconds=cfg.saml_clock_skew_seconds)
        sp_key = _sp_key(cfg)
    except (saml.SamlError, OSError, ValueError) as exc:
        log.warning("SAML logout request rejected: %s", exc)
        raise HTTPException(401, "SAML logout request rejected") from None
    with container.session() as session:
        session.add(SamlAssertionSeen(
            assertion_id=f"slo|{logout.request_id}"[:256],
            expires_at=utcnow() + timedelta(minutes=10)))
        try:
            session.commit()
        except IntegrityError:
            session.rollback()
            raise HTTPException(401, "SAML logout request rejected") from None
    ended = _end_sessions(container, logout.name_id, "identity provider logout")
    if not cfg.saml_idp_slo_url:
        return JSONResponse({"logged_out": ended}, headers={"Cache-Control": "no-store"})
    from html import escape

    answer = base64.b64encode(saml.logout_response(
        cfg.saml_sp_entity_id, cfg.saml_idp_slo_url, logout.request_id, sp_key)).decode()
    relay = (form.get("RelayState") or [""])[0]
    relay_field = f'<input type="hidden" name="RelayState" value="{escape(relay)}"/>' \
        if relay else ""
    page = ('<!DOCTYPE html><html><body onload="document.forms[0].submit()">'
            f'<form method="post" action="{escape(cfg.saml_idp_slo_url)}">'
            f'<input type="hidden" name="SAMLResponse" value="{answer}"/>{relay_field}'
            '<noscript><button type="submit">Continue</button></noscript></form></body></html>')
    return Response(page, media_type="text/html", headers={"Cache-Control": "no-store"})


@router.post("/logout")
def logout(request: Request, container: AppContainer = Depends(get_container)):
    """End the caller's own SAML session. With the IdP's logout URL configured,
    also returns where to send the browser so the IdP session ends too."""
    cfg = container.settings
    _configured(cfg)
    tenant = getattr(request.state, "tenant", None)
    if tenant is None or tenant.auth_method != "saml":
        raise HTTPException(400, "the credential is not a SAML session")
    _end_sessions(container, tenant.principal, "user logout", only_key_id=tenant.api_key_id)
    redirect = None
    if cfg.saml_idp_slo_url:
        redirect = saml.logout_request_url(cfg.saml_idp_slo_url, cfg.saml_sp_entity_id,
                                           tenant.principal, _sp_key(cfg))
    return JSONResponse({"logged_out": True, "idp_logout_url": redirect},
                        headers={"Cache-Control": "no-store"})


@router.get("/metadata")
def metadata(container: AppContainer = Depends(get_container)):
    cfg = container.settings
    _configured(cfg)
    cert = Path(cfg.saml_sp_cert_file).read_bytes() if cfg.saml_sp_cert_file else None
    return Response(saml.sp_metadata(cfg.saml_sp_entity_id, cfg.saml_acs_url,
                                     slo_url=_slo_url(cfg), sp_cert_pem=cert),
                    media_type="application/samlmetadata+xml")


REQUEST_COOKIE = "acp_saml_req"


@router.get("/login")
def login(RelayState: str = "",  # noqa: N803  (the SAML parameter name)
          container: AppContainer = Depends(get_container)):
    """SP-initiated sign-on: send the browser to the identity provider with an
    AuthnRequest. The request id is remembered server-side (single use, short
    lived) and in a cookie, so the answer must come back through the browser
    that asked for it."""
    cfg = container.settings
    _configured(cfg)
    if not cfg.saml_idp_sso_url:
        raise HTTPException(404, "SP-initiated SAML is not configured")
    if len(RelayState) > 80:
        raise HTTPException(400, "RelayState is limited to 80 bytes")
    request_id, xml = saml.authn_request(cfg.saml_sp_entity_id, cfg.saml_acs_url,
                                         cfg.saml_idp_sso_url)
    with container.session() as session:
        session.add(SamlAssertionSeen(
            assertion_id=f"req|{request_id}",
            expires_at=utcnow() + timedelta(seconds=cfg.saml_request_ttl_seconds)))
        session.commit()
    response = RedirectResponse(saml.redirect_url(cfg.saml_idp_sso_url, xml, RelayState),
                                status_code=302, headers={"Cache-Control": "no-store"})
    # SameSite=None: the identity provider posts back cross-site.
    response.set_cookie(REQUEST_COOKIE, request_id, max_age=cfg.saml_request_ttl_seconds,
                        path="/sso/saml", secure=True, httponly=True, samesite="none")
    return response


def _consume_request(session, request: Request, request_id: str) -> bool:
    """True if ``request_id`` is an unexpired AuthnRequest issued here to this
    browser. It is deleted either way it is found: a request answers once."""
    cookie = request.cookies.get(REQUEST_COOKIE, "")
    row = session.get(SamlAssertionSeen, f"req|{request_id}")
    if row is None:
        return False
    live = row.expires_at > utcnow()
    session.execute(delete(SamlAssertionSeen).where(
        SamlAssertionSeen.assertion_id == f"req|{request_id}"))
    return live and hmac.compare_digest(cookie.encode(), request_id.encode())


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
            clock_skew_seconds=cfg.saml_clock_skew_seconds, sp_key=_sp_key(cfg))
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
        if identity.in_response_to:
            ours = _consume_request(session, request, identity.in_response_to)
            session.commit()
            bind_tenant(session, tenant_id)
            if not ours:
                log.warning("SAML response answers a request that is unknown, used, expired "
                            "or from another browser")
                raise HTTPException(401, "SAML response rejected")
        elif not cfg.saml_allow_unsolicited:
            log.warning("unsolicited SAML response refused (ACP_SAML_ALLOW_UNSOLICITED=false)")
            raise HTTPException(401, "SAML response rejected")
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
    response = JSONResponse(body, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})
    if identity.in_response_to:
        response.delete_cookie(REQUEST_COOKIE, path="/sso/saml")
    return response
