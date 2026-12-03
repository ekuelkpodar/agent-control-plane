"""Signing and envelope-encryption primitives.

``Signer`` is the seam for a KMS/HSM: anything with ``key_id``, ``public_key_b64``
and ``sign()`` can replace the local Ed25519 implementation. Only the local
implementation ships in this repository.
"""

from __future__ import annotations

import base64
import logging
from typing import Protocol

from nacl.exceptions import BadSignatureError, CryptoError
from nacl.secret import SecretBox
from nacl.signing import SigningKey, VerifyKey
from nacl.utils import random as nacl_random

from acp.core.utils import sha256_hex

log = logging.getLogger(__name__)


def key_id_for(public_key: bytes) -> str:
    return sha256_hex(public_key)[:16]


class Signer(Protocol):
    key_id: str
    public_key_b64: str
    ephemeral: bool

    def sign(self, message: bytes) -> str: ...


class Ed25519Signer:
    """Local Ed25519 signer. ``seed_b64`` None => ephemeral key (development only)."""

    def __init__(self, seed_b64: str | None, *, purpose: str):
        self.ephemeral = not seed_b64
        if seed_b64:
            self._key = SigningKey(base64.b64decode(seed_b64))
        else:
            log.warning(
                "%s signing key not configured: generated an EPHEMERAL Ed25519 key. "
                "Signatures will not verify after a restart or on another replica.", purpose)
            self._key = SigningKey.generate()
        self.public_key = bytes(self._key.verify_key)
        self.public_key_b64 = base64.b64encode(self.public_key).decode()
        self.key_id = key_id_for(self.public_key)
        self.seed = bytes(self._key)

    def sign(self, message: bytes) -> str:
        return base64.b64encode(self._key.sign(message).signature).decode()


class KeyRing:
    """Public keys by key id: the active key plus retired keys, for verification."""

    def __init__(self, public_keys_b64: list[str]):
        self._keys: dict[str, VerifyKey] = {}
        for b64 in public_keys_b64:
            b64 = b64.strip()
            if not b64:
                continue
            raw = base64.b64decode(b64)
            self._keys[key_id_for(raw)] = VerifyKey(raw)

    def public_keys(self) -> dict[str, str]:
        return {kid: base64.b64encode(bytes(vk)).decode() for kid, vk in self._keys.items()}

    def verify(self, key_id: str, message: bytes, signature_b64: str) -> bool:
        vk = self._keys.get(key_id)
        if vk is None:
            return False
        try:
            vk.verify(message, base64.b64decode(signature_b64))
            return True
        except (BadSignatureError, ValueError):
            return False


class EnvelopeCipher:
    """Master key wraps per-tenant data keys; data keys encrypt payloads
    (XSalsa20-Poly1305). Dropping a tenant's wrapped key makes its payloads
    unrecoverable (crypto-shredding)."""

    def __init__(self, master_key_b64: str | None):
        self.ephemeral = not master_key_b64
        if master_key_b64:
            master = base64.b64decode(master_key_b64)
            if len(master) != SecretBox.KEY_SIZE:
                raise ValueError("ACP_DATA_ENCRYPTION_KEY_B64 must decode to 32 bytes")
        else:
            log.warning(
                "ACP_DATA_ENCRYPTION_KEY_B64 not configured: using an EPHEMERAL master key. "
                "Stored audit payloads will be unreadable after a restart.")
            master = nacl_random(SecretBox.KEY_SIZE)
        self._master = SecretBox(master)

    def new_wrapped_key(self) -> str:
        return base64.b64encode(self._master.encrypt(nacl_random(SecretBox.KEY_SIZE))).decode()

    def _data_box(self, wrapped_key: str) -> SecretBox:
        return SecretBox(self._master.decrypt(base64.b64decode(wrapped_key)))

    def encrypt(self, wrapped_key: str, plaintext: bytes) -> str:
        return base64.b64encode(self._data_box(wrapped_key).encrypt(plaintext)).decode()

    def decrypt(self, wrapped_key: str, ciphertext: str) -> bytes | None:
        try:
            return self._data_box(wrapped_key).decrypt(base64.b64decode(ciphertext))
        except CryptoError:
            return None
