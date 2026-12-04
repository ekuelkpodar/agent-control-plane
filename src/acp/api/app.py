"""FastAPI application factory: acp.api:app.

Serves ../dashboard static at /dashboard when the dashboard directory exists
(it is owned by a parallel agent; the API must not break when absent).
"""

from __future__ import annotations

import logging
import os

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from acp import __version__
from acp.api.middleware import AuthMiddleware, CorrelationMiddleware, ResidencyGate
from acp.api.routers import (
    admin,
    agents,
    approvals,
    audit,
    cost,
    evaluations,
    models,
    scim,
    sso,
    tasks,
    tools,
)
from acp.core.config import Settings, settings
from acp.core.container import build_container
from acp.core.errors import (
    ApprovalRequired,
    BudgetExhausted,
    Conflict,
    InvalidTransition,
    NotFound,
    PolicyDenied,
    SecurityViolation,
)
from acp.governance import spool
from acp.identity import Authenticator, build_throttle

log = logging.getLogger(__name__)


def create_app(app_settings: Settings | None = None) -> FastAPI:
    cfg = app_settings or settings
    container = build_container(cfg)

    app = FastAPI(
        title="Agent Control Plane",
        version=__version__,
        description=(
            "Governed management layer for AI agent fleets: registry, admission, "
            "planning, routing, policy/risk/approvals, durable execution, audit."
        ),
    )
    app.state.container = container

    app.state.residency = ResidencyGate(cfg.region, container.session_factory)
    app.add_middleware(CorrelationMiddleware)
    app.add_middleware(AuthMiddleware,
                       authenticator=Authenticator(cfg, container.session_factory),
                       max_failures_per_minute=cfg.auth_max_failures_per_minute,
                       throttle=build_throttle(cfg, container.session_factory),
                       residency=app.state.residency)

    # ---- error mapping (fail-closed semantics preserved over HTTP) ----
    @app.exception_handler(NotFound)
    async def _not_found(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=404)

    @app.exception_handler(SecurityViolation)
    async def _security(request, exc):
        # Any cross-tenant access attempt = SecurityViolationDetected event + deny.
        ctx = getattr(request.state, "tenant", None)
        # Recorded in the ledger, or spooled to disk and replayed if the ledger
        # cannot be written right now. The request is denied either way.
        spool.audit_denial(
            request.app.state.container,
            tenant_id=ctx.tenant_id if ctx else "unknown",
            event_type="SecurityViolationDetected",
            actor={"type": "principal", "principal": ctx.principal if ctx else "unauthenticated"},
            action=request.url.path, inputs={"detail": str(exc)},
            event_payload={"detail": str(exc), "path": request.url.path})
        return JSONResponse({"detail": f"security violation: {exc}"}, status_code=403)

    @app.exception_handler(PolicyDenied)
    async def _denied(request, exc):
        return JSONResponse(
            {"decision": "deny", "reason": exc.reason, "reasons": exc.reasons},
            status_code=403)

    @app.exception_handler(BudgetExhausted)
    async def _budget(request, exc):
        return JSONResponse({"decision": "deny", "reason": str(exc)}, status_code=403)

    @app.exception_handler(InvalidTransition)
    async def _transition(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.exception_handler(Conflict)
    async def _conflict(request, exc):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    @app.exception_handler(ApprovalRequired)
    async def _approval(request, exc):
        return JSONResponse(
            {"approval_id": exc.approval_id, "status": "approval_required"},
            status_code=202)

    # ---- routers ----
    app.include_router(agents.router, prefix="/api/v1")
    app.include_router(tasks.router, prefix="/api/v1")
    app.include_router(tools.router, prefix="/api/v1")
    app.include_router(approvals.router, prefix="/api/v1")
    app.include_router(audit.router, prefix="/api/v1")
    app.include_router(cost.router, prefix="/api/v1")
    app.include_router(evaluations.router, prefix="/api/v1")
    app.include_router(admin.router, prefix="/api/v1")
    app.include_router(models.router, prefix="/api/v1")
    app.include_router(scim.router)
    app.include_router(sso.router)

    @app.get("/.well-known/jwks.json", include_in_schema=False)
    def _jwks():
        """Public key for verifying delegation tokens."""
        return container.delegation_issuer.jwks()

    # Root-level health alias (contract: GET /health). The versioned
    # /api/v1/health remains the canonical endpoint.
    @app.get("/health", include_in_schema=False)
    def _health_alias():
        from acp.api.routers.evaluations import health

        return health()

    # ---- dashboard static (optional; owned by parallel agent) ----
    dashboard_dir = os.path.join(os.path.dirname(__file__), "..", "..", "..", "apps", "dashboard")
    dashboard_dir = os.path.abspath(dashboard_dir)
    if os.path.isdir(dashboard_dir):
        app.mount("/dashboard", StaticFiles(directory=dashboard_dir, html=True), name="dashboard")
        log.info("serving dashboard static from %s", dashboard_dir)
    else:
        log.info("dashboard static not present; /dashboard disabled")

    @app.on_event("startup")
    async def _startup():
        log.info("ACP api startup (version=%s, planner=%s)", __version__, cfg.planner)
        spool.drain(container)  # audit records spooled before a restart

    return app


app = create_app()


def tls_options(cfg) -> dict:
    """uvicorn TLS arguments from settings. With a client CA configured the
    listener verifies client certificates; with tls_require_client_cert it
    refuses connections that present none (mutual TLS)."""
    import ssl

    if not (cfg.tls_cert_file and cfg.tls_key_file):
        if cfg.tls_require_client_cert or cfg.tls_client_ca_file:
            raise RuntimeError("client certificate verification needs ACP_TLS_CERT_FILE "
                               "and ACP_TLS_KEY_FILE")
        return {}
    opts: dict = {"ssl_certfile": cfg.tls_cert_file, "ssl_keyfile": cfg.tls_key_file,
                  "ssl_version": ssl.PROTOCOL_TLS_SERVER,
                  # TLS 1.2+ AEAD suites with forward secrecy (TLS 1.3 suites are always on).
                  "ssl_ciphers": "ECDHE+AESGCM:ECDHE+CHACHA20"}
    if cfg.tls_require_client_cert and not cfg.tls_client_ca_file:
        raise RuntimeError("ACP_TLS_REQUIRE_CLIENT_CERT needs ACP_TLS_CLIENT_CA_FILE")
    if cfg.tls_client_ca_file:
        opts["ssl_ca_certs"] = cfg.tls_client_ca_file
        opts["ssl_cert_reqs"] = (ssl.CERT_REQUIRED if cfg.tls_require_client_cert
                                 else ssl.CERT_OPTIONAL)
        # Hand the verified client certificate to the application (workload identity).
        from acp.identity.workload import http_protocol

        opts["http"] = http_protocol()
    return opts


def main() -> None:
    import os

    import uvicorn

    from acp.core.config import settings as cfg

    # Loopback unless told otherwise; containers set ACP_HOST=0.0.0.0 explicitly.
    uvicorn.run("acp.api.app:app", host=os.environ.get("ACP_HOST", "127.0.0.1"),
                port=int(os.environ.get("ACP_PORT", "8000")), **tls_options(cfg))
