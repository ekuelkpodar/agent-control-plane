"""Authenticated request context. Every field comes from a verified
credential (API key record or validated OIDC token), never from a
caller-supplied header."""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass

tenant_ctx: ContextVar[TenantContext | None] = ContextVar("tenant_ctx", default=None)


@dataclass(frozen=True)
class TenantContext:
    tenant_id: str
    principal: str  # authenticated human user or service account
    api_key_id: str = ""
    role: str = "viewer"
    auth_method: str = "api_key"  # api_key | oidc | bootstrap


def current_tenant() -> TenantContext:
    ctx = tenant_ctx.get()
    if ctx is None:
        raise RuntimeError("no tenant context active")
    return ctx
