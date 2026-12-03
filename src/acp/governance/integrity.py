"""Integrity seals for registry records.

The control plane signs the authority-bearing fields of every tool and agent
when it is registered or changed through the API, and re-checks the seal at
the tool-invocation choke point. A grant, risk class or schema altered
directly in the database (bypassing RBAC and the audit trail) no longer
matches its seal and the call is denied.
"""

from __future__ import annotations

from acp.core.crypto import KeyRing, Signer
from acp.core.utils import canonical_json


def tool_material(row) -> dict:
    return {"kind": "tool", "id": row.id, "tenant_id": row.tenant_id, "name": row.name,
            "version": row.version, "risk_class": row.risk_class, "schema": row.schema,
            "auth": row.auth, "cost_per_call": row.cost_per_call, "metadata": row.metadata_}


def agent_material(row) -> dict:
    return {"kind": "agent", "id": row.id, "tenant_id": row.tenant_id, "name": row.name,
            "version": row.version, "status": row.status, "capabilities": row.capabilities,
            "model_config": row.model_config, "tool_ids": row.tool_ids,
            "max_risk_level": row.max_risk_level, "suspended": bool(row.suspended),
            "governance": row.governance or {}}


class RegistrySealer:
    def __init__(self, signer: Signer, keyring: KeyRing):
        self._signer = signer
        self._keyring = keyring

    def _seal(self, material: dict) -> str:
        return f"{self._signer.key_id}:{self._signer.sign(canonical_json(material).encode())}"

    def _check(self, material: dict, seal: str) -> bool:
        key_id, _, sig = (seal or "").partition(":")
        return bool(sig) and self._keyring.verify(key_id, canonical_json(material).encode(), sig)

    def seal_tool(self, row) -> None:
        row.integrity_sig = self._seal(tool_material(row))

    def seal_agent(self, row) -> None:
        row.integrity_sig = self._seal(agent_material(row))

    def tool_ok(self, row) -> bool:
        return self._check(tool_material(row), row.integrity_sig)

    def agent_ok(self, row) -> bool:
        return self._check(agent_material(row), row.integrity_sig)
