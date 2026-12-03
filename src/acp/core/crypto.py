"""Signing and envelope-encryption primitives.

Signing
    ``Signer`` is what the ledger, the registry sealer and the delegation
    issuer depend on. Two implementations ship:

    * ``Ed25519Signer``: the private key is held by this process (from a
      base64 seed). Simple, but the service can sign anything.
    * ``VaultTransitSigner``: the private key stays inside HashiCorp Vault's
      Transit engine (which can itself be HSM-backed). The service asks Vault
      to sign and never sees key material; Vault's audit device records every
      signature request.

Encryption
    ``EnvelopeCipher`` encrypts payloads with per-tenant data keys
    (AES-256-GCM). Data keys are wrapped by a ``KeyWrapper``: a local master
    key, or Vault Transit so the master key also never leaves Vault.

All primitives come from ``cryptography`` (OpenSSL), so on a host whose
OpenSSL runs a FIPS provider the service uses validated implementations.
``fips_enabled()`` reports that; ``ACP_FIPS_MODE`` makes it a start-up
requirement. Ciphertexts written by 0.2.0 (libsodium SecretBox) are still
readable unless FIPS mode is on.
"""

from __future__ import annotations

import base64
import logging
import os
import time
from typing import Protocol

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from acp.core.utils import sha256_hex

log = logging.getLogger(__name__)

_V2 = "v2:"  # AES-256-GCM, nonce || ciphertext+tag


def key_id_for(public_key: bytes) -> str:
    return sha256_hex(public_key)[:16]


def fips_enabled() -> bool:
    """True when the OpenSSL backing ``cryptography`` runs in FIPS mode."""
    try:
        from cryptography.hazmat.backends.openssl import backend

        return bool(getattr(backend, "_fips_enabled", False))
    except Exception:
        return False


class Signer(Protocol):
    key_id: str
    public_key: bytes
    public_key_b64: str
    ephemeral: bool
    custody: str  # "process" | "vault-transit"

    def sign(self, message: bytes) -> str: ...

    def verify_keys_b64(self) -> list[str]: ...


class Ed25519Signer:
    """Ed25519 signer whose private key lives in this process.
    ``seed_b64`` None => ephemeral key (development only)."""

    custody = "process"

    def __init__(self, seed_b64: str | None, *, purpose: str):
        self.ephemeral = not seed_b64
        if seed_b64:
            self._key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(seed_b64))
        else:
            log.warning(
                "%s signing key not configured: generated an EPHEMERAL Ed25519 key. "
                "Signatures will not verify after a restart or on another replica.", purpose)
            self._key = Ed25519PrivateKey.generate()
        self.public_key = self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.public_key_b64 = base64.b64encode(self.public_key).decode()
        self.key_id = key_id_for(self.public_key)

    def sign(self, message: bytes) -> str:
        return base64.b64encode(self._key.sign(message)).decode()

    def verify_keys_b64(self) -> list[str]:
        return [self.public_key_b64]


class VaultClient:
    """Minimal Vault HTTP client shared by the Transit signer, the Transit key
    wrapper and the secret broker. Supports a CA bundle and a client
    certificate (mutual TLS) and a token read from a file on every call, so a
    Vault Agent can rotate it."""

    def __init__(self, addr: str, token: str | None = None, token_file: str | None = None,
                 *, ca_file: str | None = None, client_cert: str | None = None,
                 client_key: str | None = None, namespace: str | None = None, client=None):
        import httpx

        if not addr:
            raise ValueError("Vault requires ACP_VAULT_ADDR")
        if not (token or token_file):
            raise ValueError("Vault requires ACP_VAULT_TOKEN or ACP_VAULT_TOKEN_FILE")
        self.addr = addr.rstrip("/")
        self._token = token
        self._token_file = token_file
        self._namespace = namespace
        if client is None:
            kwargs: dict = {"timeout": 5.0}
            if ca_file:
                kwargs["verify"] = ca_file
            if client_cert:
                kwargs["cert"] = (client_cert, client_key) if client_key else client_cert
            client = httpx.Client(**kwargs)
        self._client = client

    def _headers(self) -> dict[str, str]:
        token = self._token or ""
        if self._token_file:
            with open(self._token_file, encoding="utf-8") as fh:
                token = fh.read().strip()
        headers = {"X-Vault-Token": token}
        if self._namespace:
            headers["X-Vault-Namespace"] = self._namespace
        return headers

    def request(self, method: str, path: str, json: dict | None = None):
        return self._client.request(method, f"{self.addr}/v1/{path.lstrip('/')}",
                                    headers=self._headers(), json=json)

    def read(self, path: str) -> dict:
        resp = self.request("GET", path)
        resp.raise_for_status()
        return resp.json()

    def write(self, path: str, body: dict | None = None) -> dict:
        resp = self.request("POST", path, json=body or {})
        resp.raise_for_status()
        return resp.json() if resp.content else {}


class VaultTransitSigner:
    """Signs with an Ed25519 key held in Vault Transit.

    The key version in use is pinned when the service starts, so ``key_id``
    always names the key that produced a signature. After ``vault write -f
    transit/keys/<name>/rotate`` restart the service to sign with the new
    version; every earlier version stays in the verification key ring.
    """

    custody = "vault-transit"
    ephemeral = False

    def __init__(self, vault: VaultClient, key_name: str, *, mount: str = "transit"):
        self._vault = vault
        self._mount = mount.strip("/")
        self._name = key_name
        data = vault.read(f"{self._mount}/keys/{key_name}")["data"]
        if data.get("type") != "ed25519":
            raise ValueError(f"Vault transit key {key_name!r} must be of type ed25519")
        self._version = int(data["latest_version"])
        self._all: dict[int, str] = {int(v): info["public_key"]
                                     for v, info in data["keys"].items()}
        self.public_key_b64 = self._all[self._version]
        self.public_key = base64.b64decode(self.public_key_b64)
        self.key_id = key_id_for(self.public_key)

    def sign(self, message: bytes) -> str:
        out = self._vault.write(
            f"{self._mount}/sign/{self._name}",
            {"input": base64.b64encode(message).decode(), "key_version": self._version})
        # "vault:v<version>:<base64 signature>"
        return out["data"]["signature"].split(":", 2)[2]

    def verify_keys_b64(self) -> list[str]:
        return [self._all[v] for v in sorted(self._all)]


class KeyRing:
    """Public keys by key id: the active key plus retired keys, for verification."""

    def __init__(self, public_keys_b64: list[str]):
        self._keys: dict[str, Ed25519PublicKey] = {}
        self._raw: dict[str, bytes] = {}
        for b64 in public_keys_b64:
            b64 = b64.strip()
            if not b64:
                continue
            raw = base64.b64decode(b64)
            kid = key_id_for(raw)
            self._keys[kid] = Ed25519PublicKey.from_public_bytes(raw)
            self._raw[kid] = raw

    def public_keys(self) -> dict[str, str]:
        return {kid: base64.b64encode(raw).decode() for kid, raw in self._raw.items()}

    def verify(self, key_id: str, message: bytes, signature_b64: str) -> bool:
        key = self._keys.get(key_id)
        if key is None:
            return False
        try:
            key.verify(base64.b64decode(signature_b64), message)
            return True
        except (InvalidSignature, ValueError):
            return False


# ---------------------------------------------------------------- encryption

def _seal(key: bytes, plaintext: bytes) -> str:
    nonce = os.urandom(12)
    return _V2 + base64.b64encode(nonce + AESGCM(key).encrypt(nonce, plaintext, None)).decode()


def _open(key: bytes, token: str, *, allow_legacy: bool) -> bytes | None:
    if token.startswith(_V2):
        raw = base64.b64decode(token[len(_V2):])
        try:
            return AESGCM(key).decrypt(raw[:12], raw[12:], None)
        except (InvalidTag, ValueError):
            return None
    if not allow_legacy:
        return None
    try:  # 0.2.0 ciphertext (libsodium SecretBox)
        from nacl.exceptions import CryptoError
        from nacl.secret import SecretBox
    except ImportError:
        return None
    try:
        return SecretBox(key).decrypt(base64.b64decode(token))
    except (CryptoError, ValueError):
        return None


class KeyWrapper(Protocol):
    ephemeral: bool

    def wrap(self, data_key: bytes) -> str: ...

    def unwrap(self, wrapped: str) -> bytes | None: ...


class LocalKeyWrapper:
    """Wraps data keys with a 32-byte master key held by this process."""

    def __init__(self, master_key_b64: str | None, *, allow_legacy: bool = True):
        self.ephemeral = not master_key_b64
        self._allow_legacy = allow_legacy
        if master_key_b64:
            self._master = base64.b64decode(master_key_b64)
            if len(self._master) != 32:
                raise ValueError("ACP_DATA_ENCRYPTION_KEY_B64 must decode to 32 bytes")
        else:
            log.warning(
                "ACP_DATA_ENCRYPTION_KEY_B64 not configured: using an EPHEMERAL master key. "
                "Stored audit payloads will be unreadable after a restart.")
            self._master = os.urandom(32)

    def wrap(self, data_key: bytes) -> str:
        return _seal(self._master, data_key)

    def unwrap(self, wrapped: str) -> bytes | None:
        return _open(self._master, wrapped, allow_legacy=self._allow_legacy)


class VaultTransitKeyWrapper:
    """Wraps data keys with a Vault Transit encryption key (the master key
    never leaves Vault). Wrapped form: ``vault:v<n>:...``."""

    ephemeral = False

    def __init__(self, vault: VaultClient, key_name: str, *, mount: str = "transit"):
        self._vault = vault
        self._path = f"{mount.strip('/')}/{{op}}/{key_name}"

    def wrap(self, data_key: bytes) -> str:
        out = self._vault.write(self._path.format(op="encrypt"),
                                {"plaintext": base64.b64encode(data_key).decode()})
        return out["data"]["ciphertext"]

    def unwrap(self, wrapped: str) -> bytes | None:
        try:
            out = self._vault.write(self._path.format(op="decrypt"), {"ciphertext": wrapped})
        except Exception as exc:
            log.error("Vault transit could not unwrap a data key: %s", exc)
            return None
        return base64.b64decode(out["data"]["plaintext"])


class EnvelopeCipher:
    """Per-tenant data keys encrypt payloads (AES-256-GCM); a ``KeyWrapper``
    protects the data keys. Dropping a tenant's wrapped key makes its payloads
    unrecoverable (crypto-shredding)."""

    def __init__(self, master_key_b64: str | None = None, *, wrapper: KeyWrapper | None = None,
                 allow_legacy: bool = True, cache_seconds: float = 300.0):
        self._wrapper = wrapper or LocalKeyWrapper(master_key_b64, allow_legacy=allow_legacy)
        self.ephemeral = self._wrapper.ephemeral
        self._allow_legacy = allow_legacy
        self._cache: dict[str, tuple[float, bytes]] = {}
        self._cache_seconds = cache_seconds

    def new_wrapped_key(self) -> str:
        return self._wrapper.wrap(os.urandom(32))

    def _data_key(self, wrapped_key: str) -> bytes | None:
        hit = self._cache.get(wrapped_key)
        if hit and time.time() - hit[0] < self._cache_seconds:
            return hit[1]
        key = self._wrapper.unwrap(wrapped_key)
        if key is not None:
            self._cache[wrapped_key] = (time.time(), key)
        return key

    def forget(self, wrapped_key: str) -> None:
        """Drop a cached data key (called when a tenant's key is destroyed)."""
        self._cache.pop(wrapped_key, None)

    def encrypt(self, wrapped_key: str, plaintext: bytes) -> str:
        key = self._data_key(wrapped_key)
        if key is None:
            raise ValueError("tenant data key could not be unwrapped")
        return _seal(key, plaintext)

    def decrypt(self, wrapped_key: str, ciphertext: str) -> bytes | None:
        key = self._data_key(wrapped_key)
        if key is None:
            return None
        return _open(key, ciphertext, allow_legacy=self._allow_legacy)


# ---------------------------------------------------------------- factories

def build_vault_client(settings) -> VaultClient:
    return VaultClient(
        settings.vault_addr, settings.vault_token, settings.vault_token_file,
        ca_file=settings.vault_ca_file, client_cert=settings.vault_client_cert_file,
        client_key=settings.vault_client_key_file, namespace=settings.vault_namespace)


def build_signer(settings, *, purpose: str, seed_b64: str | None, transit_key: str | None,
                 vault: VaultClient | None = None) -> Signer:
    backend = (settings.signer_backend or "local").lower()
    if backend == "vault-transit":
        if not transit_key:
            raise ValueError(f"{purpose}: ACP_SIGNER_BACKEND=vault-transit needs a transit key name")
        return VaultTransitSigner(vault or build_vault_client(settings), transit_key,
                                  mount=settings.vault_transit_mount)
    if backend != "local":
        raise ValueError(f"unknown ACP_SIGNER_BACKEND: {settings.signer_backend!r}")
    return Ed25519Signer(seed_b64, purpose=purpose)


def build_cipher(settings, vault: VaultClient | None = None) -> EnvelopeCipher:
    allow_legacy = not settings.fips_mode
    if settings.data_encryption_transit_key:
        wrapper = VaultTransitKeyWrapper(vault or build_vault_client(settings),
                                         settings.data_encryption_transit_key,
                                         mount=settings.vault_transit_mount)
        return EnvelopeCipher(wrapper=wrapper, allow_legacy=allow_legacy)
    return EnvelopeCipher(settings.data_encryption_key_b64, allow_legacy=allow_legacy)
