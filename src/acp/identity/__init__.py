"""Authentication: who is calling, for which tenant, with which role.

Three credential types, all carried as ``Authorization: Bearer <credential>``:

* **API key** ``acp_<key id>_<secret>``: a per-principal credential stored as a
  SHA-256 hash, bound to one tenant, one principal and one role.
* **OIDC access/ID token** from the enterprise identity provider. Tenant,
  principal and roles come from validated claims.
* **Bootstrap key** (``ACP_API_KEY``): platform_admin, used to provision the
  first API keys. It is the only credential allowed to pick its tenant with
  ``X-Tenant-ID``. Disable it once real credentials exist.

Nothing here trusts ``X-Role`` or ``X-Principal``.
"""

from __future__ import annotations

import hmac
import json
import logging
import secrets
import threading
import time
from datetime import timedelta

import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.core.config import Settings
from acp.core.tenant import TenantContext
from acp.core.utils import sha256_hex, utcnow
from acp.db.models import ApiKey
from acp.governance.permissions import ROLE_RANK, ROLES, SSO_ROLES

log = logging.getLogger(__name__)

KEY_PREFIX = "acp_"


SAML_SESSION_ISSUER = "sso:saml"


class AuthError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# ---------------------------------------------------------------- API keys

def create_api_key(session: Session, *, tenant_id: str, principal: str, role: str,
                   created_by: str, description: str = "",
                   ttl_days: int | None = None) -> tuple[ApiKey, str]:
    """Returns (row, plaintext). The plaintext is shown once and never stored."""
    if role not in ROLES:
        raise ValueError(f"unknown role: {role}")
    key_id = secrets.token_hex(8)
    secret = secrets.token_urlsafe(32)
    row = ApiKey(
        id=key_id, tenant_id=tenant_id, principal=principal, role=role,
        secret_hash=sha256_hex(secret), description=description, created_by=created_by,
        expires_at=(utcnow() + timedelta(days=ttl_days)) if ttl_days else None,
    )
    session.add(row)
    session.flush()
    return row, f"{KEY_PREFIX}{key_id}_{secret}"


def _authenticate_api_key(session: Session, credential: str) -> TenantContext:
    try:
        _, key_id, secret = credential.split("_", 2)
    except ValueError:
        raise AuthError(401, "unauthorized: malformed API key") from None
    row = session.execute(select(ApiKey).where(ApiKey.id == key_id)).scalars().first()
    # Compare even when the key id is unknown so timing does not reveal valid ids.
    expected = row.secret_hash if row else "0" * 64
    ok = hmac.compare_digest(sha256_hex(secret), expected)
    if row is None or not ok:
        raise AuthError(401, "unauthorized: invalid API key")
    if row.revoked_at is not None:
        raise AuthError(401, "unauthorized: API key revoked")
    if row.expires_at is not None and row.expires_at <= utcnow():
        raise AuthError(401, "unauthorized: API key expired")
    # A key minted by the SAML endpoint is an SSO session, not a service credential.
    method = "saml" if row.created_by == SAML_SESSION_ISSUER else "api_key"
    return TenantContext(tenant_id=row.tenant_id, principal=row.principal,
                         api_key_id=row.id, role=row.role, auth_method=method)


# ---------------------------------------------------------------- SSO helpers

def parse_role_map(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (text or "").split(","):
        if "=" in part:
            group, _, role = part.partition("=")
            out[group.strip()] = role.strip()
    return out


def strongest_role(names, role_map: dict[str, str]) -> str | None:
    """Map IdP group or role names to the strongest control-plane role they grant."""
    valid = [r for r in (role_map.get(n, n) for n in names) if r in SSO_ROLES]
    return max(valid, key=lambda r: ROLE_RANK[r]) if valid else None


def provisioned_user(session: Session, tenant_id: str, principal: str):
    """The SCIM record for an SSO principal (matched on userName or externalId)."""
    from sqlalchemy import or_

    from acp.db.models import ScimUser

    return session.execute(select(ScimUser).where(
        ScimUser.tenant_id == tenant_id,
        or_(ScimUser.user_name == principal, ScimUser.external_id == principal))).scalars().first()


def scim_roles(session: Session, settings: Settings, tenant_id: str, user_id: str) -> list[str]:
    """Roles granted through the SCIM groups a user belongs to."""
    from acp.db.models import ScimGroup

    role_map = parse_role_map(settings.scim_group_role_map)
    if not role_map:
        return []
    groups = session.execute(select(ScimGroup).where(ScimGroup.tenant_id == tenant_id)).scalars()
    return [role_map[g.display_name] for g in groups
            if user_id in (g.members or []) and g.display_name in role_map]


def require_provisioned(session_factory, settings: Settings, ctx: TenantContext) -> TenantContext:
    """With SCIM enforced, an SSO principal must be provisioned and active.
    Deprovisioning in the IdP therefore ends access here without waiting for
    tokens to expire."""
    if not settings.scim_enforced:
        return ctx
    from acp.db import bind_tenant

    with session_factory() as session:
        bind_tenant(session, ctx.tenant_id)
        user = provisioned_user(session, ctx.tenant_id, ctx.principal)
        if user is None:
            raise AuthError(403, "user is not provisioned (SCIM)")
        if not user.active:
            raise AuthError(403, "user is deactivated (SCIM)")
    return ctx


# ---------------------------------------------------------------- OIDC

class OIDCVerifier:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._algorithms = [a.strip() for a in settings.oidc_algorithms.split(",") if a.strip()]
        self._static = None
        self._client = None
        if settings.oidc_jwks_json:
            self._static = jwt.PyJWKSet.from_dict(json.loads(settings.oidc_jwks_json))
        elif settings.oidc_jwks_url:
            self._client = jwt.PyJWKClient(settings.oidc_jwks_url, cache_keys=True, lifespan=300)
        self._role_map = parse_role_map(settings.oidc_role_map)

    @property
    def enabled(self) -> bool:
        return bool(self._settings.oidc_issuer and (self._static or self._client))

    def _key_for(self, token: str):
        if self._client is not None:
            return self._client.get_signing_key_from_jwt(token).key
        kid = jwt.get_unverified_header(token).get("kid")
        for k in self._static.keys:
            if kid is None or k.key_id == kid:
                return k.key
        raise jwt.InvalidTokenError("no matching signing key")

    def verify(self, token: str) -> TenantContext:
        s = self._settings
        try:
            claims = jwt.decode(
                token, self._key_for(token), algorithms=self._algorithms,
                issuer=s.oidc_issuer, audience=s.oidc_audience,
                options={"require": ["exp", "iss"], "verify_aud": bool(s.oidc_audience)},
            )
        except Exception as exc:  # any validation failure is an authentication failure
            raise AuthError(401, f"unauthorized: invalid token ({type(exc).__name__})") from exc
        tenant = claims.get(s.oidc_tenant_claim)
        principal = claims.get(s.oidc_principal_claim)
        if not tenant or not principal:
            raise AuthError(403, "token lacks tenant or principal claim")
        raw = claims.get(s.oidc_roles_claim) or []
        if isinstance(raw, str):
            raw = raw.split()
        role = strongest_role(raw, self._role_map)
        if role is None:
            raise AuthError(403, "token carries no role recognised by the control plane")
        return TenantContext(tenant_id=str(tenant), principal=str(principal),
                             role=role, auth_method="oidc")


# ---------------------------------------------------------------- throttle

class FailureThrottle:
    """Sliding one-minute window of failed authentications per client address,
    per process. ``SharedFailureThrottle`` is the fleet-wide one."""

    def __init__(self, max_failures: int):
        self._max = max_failures
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def blocked(self, client: str) -> bool:
        if self._max <= 0:
            return False
        now = time.time()
        with self._lock:
            hits = [t for t in self._hits.get(client, []) if now - t < 60]
            self._hits[client] = hits
            return len(hits) >= self._max

    def record(self, client: str) -> None:
        with self._lock:
            self._hits.setdefault(client, []).append(time.time())


class SharedFailureThrottle:
    """Failed-authentication counter kept in the database, so the limit holds
    across every replica. Counts the current and the previous minute. If the
    database cannot be reached the per-process throttle still applies."""

    def __init__(self, max_failures: int, session_factory):
        self._max = max_failures
        self._session_factory = session_factory
        self._local = FailureThrottle(max_failures)

    def blocked(self, client: str) -> bool:
        if self._max <= 0:
            return False
        if self._local.blocked(client):
            return True
        from sqlalchemy import func

        from acp.db.models import AuthFailure

        minute = int(time.time() // 60)
        try:
            with self._session_factory() as session:
                total = session.execute(
                    select(func.coalesce(func.sum(AuthFailure.count), 0)).where(
                        AuthFailure.client == client, AuthFailure.window >= minute - 1)
                ).scalar_one()
            return int(total) >= self._max
        except Exception as exc:
            log.warning("shared auth throttle unavailable (%s); using per-process counter", exc)
            return False

    def record(self, client: str) -> None:
        self._local.record(client)
        from sqlalchemy.exc import IntegrityError

        from acp.db.models import AuthFailure

        minute = int(time.time() // 60)
        try:
            with self._session_factory() as session:
                bump = (AuthFailure.__table__.update()
                        .where(AuthFailure.client == client, AuthFailure.window == minute)
                        .values(count=AuthFailure.count + 1))
                if session.execute(bump).rowcount == 0:
                    try:
                        session.add(AuthFailure(client=client, window=minute, count=1))
                        session.flush()
                    except IntegrityError:  # another replica inserted the row first
                        session.rollback()
                        session.execute(bump)
                session.commit()
        except Exception as exc:
            log.warning("could not record auth failure in shared throttle: %s", exc)


def build_throttle(settings: Settings, session_factory):
    if (settings.auth_throttle_backend or "database").lower() == "memory":
        return FailureThrottle(settings.auth_max_failures_per_minute)
    return SharedFailureThrottle(settings.auth_max_failures_per_minute, session_factory)


# ---------------------------------------------------------------- entry point

class Authenticator:
    def __init__(self, settings: Settings, session_factory):
        self._settings = settings
        self._session_factory = session_factory
        self._oidc = OIDCVerifier(settings)
        from acp.identity.workload import parse_workload_map

        self._workloads = parse_workload_map(settings.spiffe_id_map)

    @property
    def workloads_enabled(self) -> bool:
        return bool(self._settings.spiffe_trust_domain and self._workloads)

    def authenticate_workload(self, cert_der: bytes) -> TenantContext:
        """A client certificate the TLS listener verified, read as an X.509-SVID."""
        from acp.identity.workload import WorkloadIdentityError, resolve_workload

        try:
            identity, grant = resolve_workload(cert_der, self._settings.spiffe_trust_domain,
                                               self._workloads)
        except WorkloadIdentityError as exc:
            log.warning("workload certificate refused: %s", exc)
            raise AuthError(401, "unauthorized: workload identity not accepted") from None
        return TenantContext(tenant_id=grant["tenant"], principal=identity, role=grant["role"],
                             auth_method="spiffe")

    def authenticate(self, authorization: str, tenant_header: str) -> TenantContext:
        if not authorization.startswith("Bearer "):
            raise AuthError(401, "unauthorized: missing bearer credential")
        credential = authorization[len("Bearer "):].strip()
        s = self._settings
        if credential.startswith(KEY_PREFIX):
            with self._session_factory() as session:
                ctx = _authenticate_api_key(session, credential)
                session.execute(
                    ApiKey.__table__.update().where(ApiKey.id == ctx.api_key_id)
                    .values(last_used_at=utcnow()))
                session.commit()
            if ctx.auth_method == "saml":
                require_provisioned(self._session_factory, s, ctx)
            return ctx
        if self._oidc.enabled and credential.count(".") == 2:
            return require_provisioned(self._session_factory, s, self._oidc.verify(credential))
        if s.bootstrap_key_enabled and hmac.compare_digest(
                credential.encode(), s.api_key.encode()):
            if s.require_tenant_header and not tenant_header:
                raise AuthError(400, "missing X-Tenant-ID header")
            return TenantContext(tenant_id=tenant_header or "default", principal="bootstrap",
                                 role="platform_admin", auth_method="bootstrap")
        raise AuthError(401, "unauthorized: invalid or missing credential")
