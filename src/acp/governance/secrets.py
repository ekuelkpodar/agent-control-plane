"""Credential brokering: agents NEVER see raw secrets.

SecretBroker interface: issue / lease / revoke / rotate.
- EnvSecretBroker: dev adapter. Reads from environment, holds values ONLY in
  memory under a lease, and WARNS LOUDLY that it is not production.
- VaultSecretBroker: HashiCorp Vault: KV v2 static secrets read at call time, and
  dynamic secrets (per-call credentials whose lease is revoked after the call).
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

    def issue(self, tenant_id: str, tool_id: str, ttl_seconds: int = 300, tool_name: str = "",
              auth: dict | None = None) -> dict:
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

    def issue(self, tenant_id: str, tool_id: str, ttl_seconds: int = 300, tool_name: str = "",
              auth: dict | None = None) -> dict:
        return {"lease_id": new_id(), "expires_at": time.time() + ttl_seconds, "_credential": ""}

    def revoke(self, lease_id: str) -> None:
        return None

    def rotate(self, tool_id: str) -> None:
        return None


class VaultSecretBroker:
    """HashiCorp Vault broker.

    Static secrets (default): reads KV v2 ``<mount>/data/<prefix>/<tenant_id>/
    <tool name>`` at call time, so a secret rotated in Vault is picked up on
    the next invocation and nothing outlives one tool call here.

    Dynamic secrets: a tool whose ``auth`` is ``{"vault": {"dynamic":
    "database/creds/reporting"}}`` gets a credential Vault mints for that one
    call (database, cloud IAM, PKI ... any engine that answers a read with a
    lease). The lease is revoked in Vault as soon as the call returns, so the
    credential stops working even if the tool leaked it. The path must start
    with one of ``dynamic_paths``: registering a tool must not let its author
    read arbitrary Vault paths with the control plane's token.

    A missing static secret yields an empty credential (the tool needs none);
    any other Vault error raises, which fails the tool call closed.
    """

    def __init__(self, addr: str, token: str | None = None, token_file: str | None = None,
                 mount: str = "secret", prefix: str = "acp/tools", client=None,
                 dynamic_paths: str = "", vault=None):
        from acp.core.crypto import VaultClient

        self._vault = vault or VaultClient(addr, token, token_file, client=client)
        self._mount = mount.strip("/")
        self._prefix = prefix.strip("/")
        self._dynamic_paths = tuple(p.strip().lstrip("/") for p in dynamic_paths.split(",")
                                    if p.strip())
        self._leases: dict[str, Lease] = {}
        self._vault_leases: dict[str, str] = {}  # our lease id -> Vault lease id

    def _dynamic(self, path: str, ttl_seconds: int) -> tuple[str, dict, str]:
        path = path.strip("/")
        if ".." in path or not any(path.startswith(p) for p in self._dynamic_paths):
            raise PermissionError(
                f"Vault path {path!r} is not within ACP_VAULT_DYNAMIC_PATHS; refusing")
        body = self._vault.read(path)
        data = body.get("data") or {}
        value = str(data.get("password") or data.get("token") or data.get("secret_key")
                    or data.get("credential") or "")
        return value, data, body.get("lease_id") or ""

    def issue(self, tenant_id: str, tool_id: str, ttl_seconds: int = 300, tool_name: str = "",
              auth: dict | None = None) -> dict:
        dynamic = ((auth or {}).get("vault") or {}).get("dynamic")
        data: dict = {}
        vault_lease = ""
        if dynamic:
            value, data, vault_lease = self._dynamic(str(dynamic), ttl_seconds)
        else:
            name = (tool_name or tool_id).replace("/", "_")
            resp = self._vault.request(
                "GET", f"{self._mount}/data/{self._prefix}/{tenant_id}/{name}")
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
        if vault_lease:
            self._vault_leases[lease.lease_id] = vault_lease
        return {"lease_id": lease.lease_id, "expires_at": lease.expires_at,
                "_credential": value, "_credential_data": data, "dynamic": bool(dynamic)}

    def revoke(self, lease_id: str) -> None:
        self._leases.pop(lease_id, None)
        vault_lease = self._vault_leases.pop(lease_id, None)
        if vault_lease:
            try:
                resp = self._vault.request("PUT", "sys/leases/revoke", {"lease_id": vault_lease})
                resp.raise_for_status()
            except Exception as exc:
                # The credential still expires at its Vault TTL; say so loudly.
                log.error("could not revoke Vault lease %s (it will expire at its TTL): %s",
                          vault_lease, exc)

    def rotate(self, tool_id: str) -> None:
        for lease_id in [k for k, v in self._leases.items() if v.tool_id == tool_id]:
            self.revoke(lease_id)

    def lease_valid(self, lease_id: str) -> bool:
        lease = self._leases.get(lease_id)
        return bool(lease and lease.expires_at > time.time())


def build_secret_broker(settings):
    kind = (settings.secret_broker or "env").lower()
    if kind == "vault":
        from acp.core.crypto import build_vault_client

        return VaultSecretBroker(settings.vault_addr, mount=settings.vault_kv_mount,
                                 prefix=settings.vault_path_prefix,
                                 dynamic_paths=settings.vault_dynamic_paths,
                                 vault=build_vault_client(settings))
    if kind == "none":
        return NullSecretBroker()
    if kind == "env":
        return EnvSecretBroker()
    raise ValueError(f"unknown ACP_SECRET_BROKER: {settings.secret_broker!r}")
