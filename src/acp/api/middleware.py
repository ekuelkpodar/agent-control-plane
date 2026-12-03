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
from acp.observability import correlation_ctx, new_correlation_id

PUBLIC_PATHS = {"/health", "/api/v1/health", "/openapi.json", "/docs", "/redoc",
                "/.well-known/jwks.json"}


class CorrelationMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        cid = request.headers.get("X-Correlation-ID") or new_correlation_id()
        correlation_ctx.set(cid)
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = cid
        return response


class AuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, authenticator: Authenticator, max_failures_per_minute: int = 20,
                 throttle=None):
        super().__init__(app)
        self._auth = authenticator
        self._throttle = throttle or FailureThrottle(max_failures_per_minute)

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if path in PUBLIC_PATHS or path.startswith("/dashboard"):
            return await call_next(request)
        client = request.client.host if request.client else "unknown"
        if self._throttle.blocked(client):
            return JSONResponse({"detail": "too many failed authentication attempts"},
                                status_code=429, headers={"Retry-After": "60"})
        try:
            ctx = self._auth.authenticate(request.headers.get("Authorization", ""),
                                          request.headers.get("X-Tenant-ID", ""))
        except AuthError as exc:
            if exc.status == 401:
                self._throttle.record(client)
            return JSONResponse({"detail": exc.detail}, status_code=exc.status)
        token = tenant_ctx.set(ctx)
        request.state.tenant = ctx
        try:
            return await call_next(request)
        finally:
            tenant_ctx.reset(token)
