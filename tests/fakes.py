"""In-process stand-ins for external systems, speaking their real HTTP APIs."""

from __future__ import annotations

import base64
import json
import os

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class FakeVault:
    """Subset of Vault's HTTP API: Transit (ed25519 sign, encrypt/decrypt, rotate),
    KV v2 reads, a dynamic-credentials engine and lease revocation."""

    TOKEN = "s.test-token"

    def __init__(self):
        self.sign_keys: dict[str, list[Ed25519PrivateKey]] = {}
        self.enc_keys: dict[str, bytes] = {}
        self.kv: dict[str, dict] = {}
        self.dynamic_roles: dict[str, dict] = {}
        self.leases: dict[str, bool] = {}  # lease id -> active
        self.requests: list[tuple[str, str]] = []
        self.client = httpx.Client(transport=httpx.MockTransport(self._handle))

    def create_signing_key(self, name: str) -> None:
        self.sign_keys[name] = [Ed25519PrivateKey.generate()]

    def rotate(self, name: str) -> None:
        self.sign_keys[name].append(Ed25519PrivateKey.generate())

    def create_encryption_key(self, name: str) -> None:
        self.enc_keys[name] = os.urandom(32)

    @staticmethod
    def _pub(key: Ed25519PrivateKey) -> str:
        return base64.b64encode(
            key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()

    def _handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/v1/")
        self.requests.append((request.method, path))
        if request.headers.get("X-Vault-Token") != self.TOKEN:
            return httpx.Response(403, json={"errors": ["permission denied"]})
        body = json.loads(request.content) if request.content else {}
        parts = path.split("/")
        if parts[0] == "transit" and parts[1] == "keys" and parts[2] in self.sign_keys:
            keys = self.sign_keys[parts[2]]
            return httpx.Response(200, json={"data": {
                "type": "ed25519", "latest_version": len(keys),
                "keys": {str(i + 1): {"public_key": self._pub(k)} for i, k in enumerate(keys)}}})
        if parts[0] == "transit" and parts[1] == "sign":
            keys = self.sign_keys[parts[2]]
            version = int(body.get("key_version") or len(keys))
            sig = keys[version - 1].sign(base64.b64decode(body["input"]))
            return httpx.Response(200, json={"data": {
                "signature": f"vault:v{version}:{base64.b64encode(sig).decode()}"}})
        if parts[0] == "transit" and parts[1] == "encrypt":
            nonce = os.urandom(12)
            ct = AESGCM(self.enc_keys[parts[2]]).encrypt(
                nonce, base64.b64decode(body["plaintext"]), None)
            return httpx.Response(200, json={"data": {
                "ciphertext": "vault:v1:" + base64.b64encode(nonce + ct).decode()}})
        if parts[0] == "transit" and parts[1] == "decrypt":
            raw = base64.b64decode(body["ciphertext"].split(":", 2)[2])
            pt = AESGCM(self.enc_keys[parts[2]]).decrypt(raw[:12], raw[12:], None)
            return httpx.Response(200, json={"data": {
                "plaintext": base64.b64encode(pt).decode()}})
        if len(parts) > 2 and parts[1] == "data":  # KV v2
            key = "/".join(parts[2:])
            if key not in self.kv:
                return httpx.Response(404, json={"errors": []})
            return httpx.Response(200, json={"data": {"data": self.kv[key]}})
        if len(parts) == 3 and parts[1] == "creds" and f"{parts[0]}/{parts[2]}" in self.dynamic_roles:
            lease_id = f"{parts[0]}/creds/{parts[2]}/{len(self.leases) + 1}"
            self.leases[lease_id] = True
            return httpx.Response(200, json={
                "lease_id": lease_id, "lease_duration": 60, "renewable": True,
                "data": {"username": f"v-{len(self.leases)}", "password": f"pw-{len(self.leases)}"}})
        if path == "sys/leases/revoke":
            self.leases[body["lease_id"]] = False
            return httpx.Response(204)
        return httpx.Response(404, json={"errors": [f"no handler for {path}"]})
