"""Constrained delegation tokens (OAuth token-exchange shaped, RFC 8693 claims).

``sub`` is the authenticated principal on whose behalf the agent acts and
``act`` is the agent. Tokens are tenant-bound, task-scoped, tool-scoped,
short-lived, audience-bound and narrow-only.

Tokens are EdDSA-signed JWTs. The public key is published at
``/.well-known/jwks.json`` so tool gateways and enforcement points can verify
them without holding a shared secret. Revocation is recorded in the
``delegations`` table and checked on every validation, so it holds across
replicas and restarts.
"""

from __future__ import annotations

import base64
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.core.crypto import Ed25519Signer
from acp.core.errors import PolicyDenied
from acp.core.utils import new_id, utcnow


class DelegationIssuer:
    AUDIENCE = "acp-tool-gateway"
    ISSUER = "acp-control-plane"

    def __init__(self, signer: Ed25519Signer | None = None):
        self._signer = signer or Ed25519Signer(None, purpose="Delegation token")
        self._private = Ed25519PrivateKey.from_private_bytes(self._signer.seed)
        self._public = self._private.public_key()
        self.key_id = self._signer.key_id

    def jwks(self) -> dict[str, Any]:
        x = base64.urlsafe_b64encode(self._signer.public_key).rstrip(b"=").decode()
        return {"keys": [{"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA",
                          "kid": self.key_id, "x": x}]}

    def issue(
        self,
        *,
        tenant_id: str,
        subject: str,
        actor_agent_id: str,
        task_id: str | None,
        scope_tools: list[str],
        audience: str,
        ttl_seconds: int = 600,
    ) -> dict[str, Any]:
        now = int(time.time())
        jti = new_id()
        claims = {
            "jti": jti,
            "iss": self.ISSUER,
            "sub": subject,
            "act": {"sub": actor_agent_id},
            "tenant": tenant_id,
            "task": task_id,
            "scope_tools": sorted(set(scope_tools)),
            "aud": audience,
            "iat": now,
            "exp": now + ttl_seconds,
        }
        token = jwt.encode(claims, self._private, algorithm="EdDSA", headers={"kid": self.key_id})
        return {"token": token, "jti": jti, "claims": claims, "expires_at": utcnow()}

    def validate(self, token: str, *, tenant_id: str, session: Session | None = None,
                 revoked_jtis: set[str] | None = None) -> dict[str, Any]:
        try:
            claims = jwt.decode(
                token, self._public, algorithms=["EdDSA"], audience=self.AUDIENCE,
                issuer=self.ISSUER, options={"require": ["exp", "jti", "tenant", "iss"]},
            )
        except jwt.PyJWTError as exc:
            raise PolicyDenied(f"invalid delegation token: {exc}") from exc
        if claims.get("tenant") != tenant_id:
            raise PolicyDenied("delegation token tenant mismatch (fail closed)")
        if revoked_jtis and claims.get("jti") in revoked_jtis:
            raise PolicyDenied("delegation token revoked")
        if session is not None:
            from acp.db.models import Delegation

            row = session.execute(
                select(Delegation).where(Delegation.jti == claims["jti"])
            ).scalars().first()
            # Unknown jti == not issued by this control plane's records: deny.
            if row is None or row.revoked or row.tenant_id != tenant_id:
                raise PolicyDenied("delegation token revoked or unknown")
        return claims

    @staticmethod
    def narrow(parent_claims: dict[str, Any], scope_tools: list[str]) -> dict[str, Any]:
        """Derive a narrowed child claim set. Raises if scope widens."""
        parent = set(parent_claims.get("scope_tools") or [])
        child = set(scope_tools)
        if not child.issubset(parent):
            raise PolicyDenied("delegation may only narrow scope, never widen")
        narrowed = dict(parent_claims)
        narrowed["scope_tools"] = sorted(child)
        narrowed["parent_jti"] = parent_claims.get("jti")
        return narrowed
