"""Middleware: correlation IDs + authentication.

Identity (tenant, principal, role) is derived from the verified credential by
``acp.identity.Authenticator``. Headers such as ``X-Role`` and ``X-Principal``
are ignored; ``X-Tenant-ID`` is honoured only for the bootstrap credential.
"""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from acp.core.tenant import tenant_ctx
from acp.identity import Authenticator, AuthError, FailureThrottle
from acp.identity.workload import SCOPE_KEY as CLIENT_CERT_SCOPE_KEY
from acp.observability import correlation_ctx, new_correlation_id

PUBLIC_PATHS = {"/health", "/api/v1/health", "/openapi.json", "/docs", "/redoc",
                "/.well-known/jwks.json", "/sso/saml/metadata"}
# Authenticated by a signed SAML assertion rather than a bearer credential.
SSO_LOGIN_PATHS = {"/sso/saml/acs", "/sso/saml/login", "/sso/saml/slo"}


class CorrelationMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        cid = request.headers.get("X-Correlation-ID") or new_correlation_id()
        correlation_ctx.set(cid)
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = cid
        return response


class ResidencyGate:
    """Refuses tenants pinned to a region other than this deployment's, before
    anything of theirs is read or written here. Regions are cached briefly."""

    def __init__(self, region: str, session_factory, ttl: float = 30.0):
        self._region = region or ""
        self._session_factory = session_factory
        self._ttl = ttl
        self._cache: dict[str, tuple[float, str]] = {}

    def refusal(self, tenant_id: str) -> str | None:
        import time

        from acp.db import bind_tenant
        from acp.db.models import Tenant

        hit = self._cache.get(tenant_id)
        if hit is None or time.time() - hit[0] > self._ttl:
            with self._session_factory() as session:
                bind_tenant(session, tenant_id)
                row = session.get(Tenant, tenant_id)
                hit = (time.time(), (row.region if row else "") or "")
            self._cache[tenant_id] = hit
        pinned = hit[1]
        if pinned and pinned != self._region:
            return (f"data residency: tenant is pinned to region {pinned!r}; this deployment "
                    f"serves {self._region or 'no declared region'!r}")
        return None

    def forget(self, tenant_id: str) -> None:
        self._cache.pop(tenant_id, None)


class AuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, authenticator: Authenticator, max_failures_per_minute: int = 20,
                 throttle=None, residency: ResidencyGate | None = None):
        super().__init__(app)
        self._auth = authenticator
        self._throttle = throttle or FailureThrottle(max_failures_per_minute)
        self._residency = residency

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path in PUBLIC_PATHS or path.startswith("/dashboard"):
            return await call_next(request)
        client = request.client.host if request.client else "unknown"
        if self._throttle.blocked(client):
            return JSONResponse({"detail": "too many failed authentication attempts"},
                                status_code=429, headers={"Retry-After": "60"})
        if path in SSO_LOGIN_PATHS:
            response = await call_next(request)
            if response.status_code == 401:
                self._throttle.record(client)
            return response
        try:
            authorization = request.headers.get("Authorization", "")
            peer = (request.scope.get("extensions") or {}).get(CLIENT_CERT_SCOPE_KEY)
            if not authorization and peer and self._auth.workloads_enabled:
                # No bearer credential: the verified client certificate is the credential.
                ctx = self._auth.authenticate_workload(peer)
            else:
                ctx = self._auth.authenticate(authorization,
                                              request.headers.get("X-Tenant-ID", ""))
        except AuthError as exc:
            if exc.status == 401:
                self._throttle.record(client)
            return JSONResponse({"detail": exc.detail}, status_code=exc.status)
        if self._residency is not None and ctx.auth_method != "bootstrap":
            # The bootstrap credential stays able to administer (e.g. unpin) a tenant.
            refusal = self._residency.refusal(ctx.tenant_id)
            if refusal:
                return JSONResponse({"detail": refusal}, status_code=421)
        request.state.residency = self._residency
        token = tenant_ctx.set(ctx)
        request.state.tenant = ctx
        try:
            return await call_next(request)
        finally:
            tenant_ctx.reset(token)
