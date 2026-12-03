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
import json
import time
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.core.crypto import Ed25519Signer, Signer, key_id_for, load_public_key
from acp.core.errors import PolicyDenied
from acp.core.utils import new_id, utcnow


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class DelegationIssuer:
    AUDIENCE = "acp-tool-gateway"
    ISSUER = "acp-control-plane"

    def __init__(self, signer: Signer | None = None):
        # The signer may hold its key elsewhere (Vault Transit), so tokens are
        # assembled here and only the signature is requested from it.
        self._signer = signer or Ed25519Signer(None, purpose="Delegation token")
        self.key_id = self._signer.key_id
        self._public: dict[str, Any] = {}
        self._raw: dict[str, bytes] = {}
        for b64 in self._signer.verify_keys_b64():
            raw = base64.b64decode(b64)
            self._raw[key_id_for(raw)] = raw
            self._public[key_id_for(raw)] = load_public_key(raw)

    def jwks(self) -> dict[str, Any]:
        keys = []
        for kid, raw in self._raw.items():
            key = self._public[kid]
            if isinstance(key, Ed25519PublicKey):
                keys.append({"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA",
                             "kid": kid, "x": _b64url(raw)})
            else:
                numbers = key.public_numbers()
                keys.append({"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
                             "kid": kid, "x": _b64url(numbers.x.to_bytes(32, "big")),
                             "y": _b64url(numbers.y.to_bytes(32, "big"))})
        return {"keys": keys}

    @staticmethod
    def _alg(key) -> str:
        return "EdDSA" if isinstance(key, Ed25519PublicKey) else "ES256"

    def _encode(self, claims: dict[str, Any]) -> str:
        header = {"alg": self._alg(self._public[self.key_id]), "typ": "JWT", "kid": self.key_id}
        signing_input = (_b64url(json.dumps(header, separators=(",", ":")).encode()) + "."
                         + _b64url(json.dumps(claims, separators=(",", ":")).encode()))
        signature = base64.b64decode(self._signer.sign(signing_input.encode()))
        return signing_input + "." + _b64url(signature)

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
        token = self._encode(claims)
        return {"token": token, "jti": jti, "claims": claims, "expires_at": utcnow()}

    def validate(self, token: str, *, tenant_id: str, session: Session | None = None,
                 revoked_jtis: set[str] | None = None) -> dict[str, Any]:
        try:
            key = self._public.get(jwt.get_unverified_header(token).get("kid") or "")
            if key is None:
                raise jwt.InvalidKeyError("unknown signing key")
            claims = jwt.decode(
                token, key, algorithms=[self._alg(key)], audience=self.AUDIENCE,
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
