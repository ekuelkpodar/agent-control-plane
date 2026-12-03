"""Credential brokering: agents NEVER see raw secrets.

SecretBroker interface: issue / lease / revoke / rotate.
- EnvSecretBroker: dev adapter. Reads from environment, holds values ONLY in
  memory under a lease, and WARNS LOUDLY that it is not production.
- VaultSecretBroker: HashiCorp Vault KV v2 adapter (read at call time).
- NullSecretBroker: no brokered credentials.
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass, field

from acp.core.utils import new_id

log = logging.getLogger(__name__)


@dataclass
class Lease:
    lease_id: str
    tenant_id: str
    tool_id: str
    issued_at: float
    expires_at: float
    revoked: bool = False
    # The credential VALUE is intentionally not stored on the Lease object that
    # crosses boundaries; issue() returns a one-time envelope to the caller
    # (the tool gateway), which injects it server-side.
    _credential: str = field(default="", repr=False)


class EnvSecretBroker:
    """DEV ONLY broker. Secrets come from process env (ACP_TOOL_SECRET_<NAME>).

    WARNING: not for production — use VaultSecretBroker (Vault dynamic secrets).
    """

    def __init__(self):
        log.warning(
            "SecretBroker: using EnvSecretBroker (DEV ONLY). Agents never see raw "
            "secrets, but env-backed static secrets lack rotation/lease enforcement "
            "of Vault. Do not use in production."
        )
        self._leases: dict[str, Lease] = {}

    def _env_name(self, tool_id: str, tool_name: str = "") -> str:
        base = (tool_name or tool_id).upper().replace("-", "_").replace(" ", "_")
        return f"ACP_TOOL_SECRET_{base}"

    def issue(self, tenant_id: str, tool_id: str, ttl_seconds: int = 300, tool_name: str = "") -> dict:
        value = os.environ.get(self._env_name(tool_id, tool_name), "")
        if not value:
            log.warning("EnvSecretBroker: no secret configured for tool %r; issuing empty lease", tool_id)
        lease = Lease(
            lease_id=new_id(), tenant_id=tenant_id, tool_id=tool_id,
            issued_at=time.time(), expires_at=time.time() + ttl_seconds,
            _credential=value,
        )
        self._leases[lease.lease_id] = lease
        # The envelope hands the VALUE only to the tool gateway (server-side
        # injection). It is never placed in agent-visible context.
        return {"lease_id": lease.lease_id, "expires_at": lease.expires_at, "_credential": value}

    def revoke(self, lease_id: str) -> None:
        lease = self._leases.get(lease_id)
        if lease:
            lease.revoked = True
            lease._credential = ""

    def rotate(self, tool_id: str) -> None:
        for lease in self._leases.values():
            if lease.tool_id == tool_id and not lease.revoked:
                lease.revoked = True
                lease._credential = ""
        log.info("EnvSecretBroker: revoked all leases for tool %r (rotation = update env + restart)", tool_id)

    def lease_valid(self, lease_id: str) -> bool:
        lease = self._leases.get(lease_id)
        return bool(lease and not lease.revoked and lease.expires_at > time.time())


class NullSecretBroker:
    """No credentials are brokered (tools authenticate some other way, e.g.
    workload identity at the tool gateway)."""

    def issue(self, tenant_id: str, tool_id: str, ttl_seconds: int = 300, tool_name: str = "") -> dict:
        return {"lease_id": new_id(), "expires_at": time.time() + ttl_seconds, "_credential": ""}

    def revoke(self, lease_id: str) -> None:
        return None

    def rotate(self, tool_id: str) -> None:
        return None


class VaultSecretBroker:
    """HashiCorp Vault broker (KV v2 over the HTTP API).

    Reads ``<mount>/data/<prefix>/<tenant_id>/<tool name>`` at call time, so a
    secret rotated in Vault is picked up on the next invocation and nothing is
    cached in the control plane beyond the lifetime of one tool call. The
    Vault policy for the control plane's token should grant read on
    ``<mount>/data/<prefix>/*`` only.

    A missing secret yields an empty credential (the tool needs none); any
    other Vault error raises, which fails the tool call closed.

    Not implemented here: Vault dynamic secret engines (database, cloud IAM)
    and Kubernetes/SPIFFE auth. Supply the token via ACP_VAULT_TOKEN or
    ACP_VAULT_TOKEN_FILE (e.g. a Vault Agent sink).
    """

    def __init__(self, addr: str, token: str | None = None, token_file: str | None = None,
                 mount: str = "secret", prefix: str = "acp/tools", client=None):
        import httpx

        if not addr:
            raise ValueError("Vault broker requires ACP_VAULT_ADDR")
        if not (token or token_file):
            raise ValueError("Vault broker requires ACP_VAULT_TOKEN or ACP_VAULT_TOKEN_FILE")
        self._addr = addr.rstrip("/")
        self._token = token
        self._token_file = token_file
        self._mount = mount.strip("/")
        self._prefix = prefix.strip("/")
        self._client = client or httpx.Client(timeout=5.0)
        self._leases: dict[str, Lease] = {}

    def _current_token(self) -> str:
        if self._token_file:
            with open(self._token_file, encoding="utf-8") as fh:
                return fh.read().strip()
        return self._token or ""

    def issue(self, tenant_id: str, tool_id: str, ttl_seconds: int = 300, tool_name: str = "") -> dict:
        name = (tool_name or tool_id).replace("/", "_")
        url = f"{self._addr}/v1/{self._mount}/data/{self._prefix}/{tenant_id}/{name}"
        resp = self._client.get(url, headers={"X-Vault-Token": self._current_token()})
        if resp.status_code == 404:
            value = ""
        else:
            resp.raise_for_status()
            data = (resp.json().get("data") or {}).get("data") or {}
            value = str(data.get("credential") or data.get("value") or "")
        lease = Lease(lease_id=new_id(), tenant_id=tenant_id, tool_id=tool_id,
                      issued_at=time.time(), expires_at=time.time() + ttl_seconds,
                      _credential=value)
        self._leases[lease.lease_id] = lease
        return {"lease_id": lease.lease_id, "expires_at": lease.expires_at, "_credential": value}

    def revoke(self, lease_id: str) -> None:
        self._leases.pop(lease_id, None)

    def rotate(self, tool_id: str) -> None:
        for lease_id in [k for k, v in self._leases.items() if v.tool_id == tool_id]:
            self._leases.pop(lease_id, None)

    def lease_valid(self, lease_id: str) -> bool:
        lease = self._leases.get(lease_id)
        return bool(lease and lease.expires_at > time.time())


def build_secret_broker(settings):
    kind = (settings.secret_broker or "env").lower()
    if kind == "vault":
        return VaultSecretBroker(settings.vault_addr, settings.vault_token,
                                 settings.vault_token_file, settings.vault_kv_mount,
                                 settings.vault_path_prefix)
    if kind == "none":
        return NullSecretBroker()
    if kind == "env":
        return EnvSecretBroker()
    raise ValueError(f"unknown ACP_SECRET_BROKER: {settings.secret_broker!r}")
