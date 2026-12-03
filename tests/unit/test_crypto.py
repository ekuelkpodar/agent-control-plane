"""Key custody: local and Vault Transit signers, envelope encryption, FIPS switch."""

import base64
import os

import httpx
import pytest

from acp.core.config import Settings
from acp.core.crypto import (
    Ed25519Signer,
    EnvelopeCipher,
    KeyRing,
    VaultClient,
    VaultTransitKeyWrapper,
    VaultTransitSigner,
    build_cipher,
    build_signer,
)
from acp.governance.audit import AuditLedger
from acp.governance.delegation import DelegationIssuer
from tests.fakes import FakeVault


@pytest.fixture()
def vault():
    fake = FakeVault()
    fake.create_signing_key("acp-ledger")
    fake.create_encryption_key("acp-data")
    return fake, VaultClient("http://vault.test", fake.TOKEN, client=fake.client)


@pytest.fixture()
def session(tmp_path):
    from acp.db import get_session_factory, init_db, reset_db_cache

    reset_db_cache()
    url = f"sqlite:///{tmp_path}/c.db"
    init_db(url)
    with get_session_factory(url)() as s:
        yield s


def test_local_signer_is_deterministic_for_a_seed_and_verifies():
    seed = base64.b64encode(os.urandom(32)).decode()
    a, b = Ed25519Signer(seed, purpose="t"), Ed25519Signer(seed, purpose="t")
    assert a.key_id == b.key_id and a.sign(b"m") == b.sign(b"m")
    ring = KeyRing(a.verify_keys_b64())
    assert ring.verify(a.key_id, b"m", a.sign(b"m"))
    assert not ring.verify(a.key_id, b"other", a.sign(b"m"))


def test_transit_signer_never_holds_the_private_key(vault):
    fake, client = vault
    signer = VaultTransitSigner(client, "acp-ledger")
    assert signer.custody == "vault-transit"
    assert not any(hasattr(signer, attr) for attr in ("seed", "_key", "_private"))
    sig = signer.sign(b"entry-hash")
    assert KeyRing(signer.verify_keys_b64()).verify(signer.key_id, b"entry-hash", sig)
    assert ("POST", "transit/sign/acp-ledger") in fake.requests


def test_ledger_signed_through_transit_verifies_and_survives_key_rotation(vault, session):
    fake, client = vault
    ledger = AuditLedger(VaultTransitSigner(client, "acp-ledger"))
    for i in range(3):
        ledger.append(session, tenant_id="t1", event_type="E", actor={}, action="a", inputs={"i": i})
    session.commit()
    old_kid = ledger.key_id

    fake.rotate("acp-ledger")  # vault write -f transit/keys/acp-ledger/rotate, then restart
    rotated = AuditLedger(VaultTransitSigner(client, "acp-ledger"))
    assert rotated.key_id != old_kid
    rotated.append(session, tenant_id="t1", event_type="E", actor={}, action="a", inputs={})
    session.commit()
    out = rotated.verify(session, "t1")
    assert out["ok"] and out["checked"] == 4, out
    assert set(rotated.keyring.public_keys()) >= {old_kid, rotated.key_id}


def test_signature_always_matches_the_recorded_key_id_even_if_vault_rotates_mid_run(vault):
    fake, client = vault
    signer = VaultTransitSigner(client, "acp-ledger")
    fake.rotate("acp-ledger")  # rotated underneath a running service
    sig = signer.sign(b"m")
    assert KeyRing([signer.public_key_b64]).verify(signer.key_id, b"m", sig)


def test_delegation_tokens_signed_through_transit(vault, session):
    fake, client = vault
    fake.create_signing_key("acp-delegation")
    issuer = DelegationIssuer(VaultTransitSigner(client, "acp-delegation"))
    tok = issuer.issue(tenant_id="t1", subject="alice", actor_agent_id="a1", task_id=None,
                       scope_tools=["x"], audience=issuer.AUDIENCE)
    claims = issuer.validate(tok["token"], tenant_id="t1")
    assert claims["sub"] == "alice" and claims["act"] == {"sub": "a1"}
    assert issuer.jwks()["keys"][0]["kid"] == issuer.key_id


def test_wrong_vault_token_fails_closed(vault):
    fake, _ = vault
    bad = VaultClient("http://vault.test", "wrong", client=fake.client)
    with pytest.raises(httpx.HTTPStatusError):
        VaultTransitSigner(bad, "acp-ledger")


def test_envelope_cipher_roundtrip_and_tamper_detection():
    c = EnvelopeCipher(base64.b64encode(os.urandom(32)).decode())
    wrapped = c.new_wrapped_key()
    ct = c.encrypt(wrapped, b"evidence")
    assert ct.startswith("v2:") and c.decrypt(wrapped, ct) == b"evidence"
    raw = bytearray(base64.b64decode(ct[3:]))
    raw[-1] ^= 1
    assert c.decrypt(wrapped, "v2:" + base64.b64encode(bytes(raw)).decode()) is None


def test_data_keys_wrapped_by_vault_transit(vault):
    fake, client = vault
    c = EnvelopeCipher(wrapper=VaultTransitKeyWrapper(client, "acp-data"))
    wrapped = c.new_wrapped_key()
    assert wrapped.startswith("vault:v1:")
    assert c.decrypt(wrapped, c.encrypt(wrapped, b"x")) == b"x"
    # A second process (no cache) can only read it by asking Vault.
    assert EnvelopeCipher(wrapper=VaultTransitKeyWrapper(client, "acp-data")).decrypt(
        wrapped, c.encrypt(wrapped, b"y")) == b"y"


def test_legacy_secretbox_ciphertext_readable_unless_fips():
    from nacl.secret import SecretBox

    master = os.urandom(32)
    data_key = os.urandom(32)
    wrapped = base64.b64encode(SecretBox(master).encrypt(data_key)).decode()
    ct = base64.b64encode(SecretBox(data_key).encrypt(b"old")).decode()
    b64 = base64.b64encode(master).decode()
    assert EnvelopeCipher(b64).decrypt(wrapped, ct) == b"old"
    assert EnvelopeCipher(b64, allow_legacy=False).decrypt(wrapped, ct) is None


def test_factories_select_backend_from_settings(vault):
    fake, client = vault
    s = Settings(signer_backend="vault-transit", ledger_transit_key="acp-ledger",
                 data_encryption_transit_key="acp-data")
    assert build_signer(s, purpose="t", seed_b64=None, transit_key=s.ledger_transit_key,
                        vault=client).custody == "vault-transit"
    assert build_cipher(s, client).new_wrapped_key().startswith("vault:")
    with pytest.raises(ValueError):
        build_signer(Settings(signer_backend="hsm9000"), purpose="t", seed_b64=None,
                     transit_key=None)


def test_fips_mode_is_a_startup_requirement():
    from acp.core import posture
    from acp.core.crypto import fips_enabled

    findings = posture.findings(Settings(fips_mode=True))
    assert any("FIPS" in f for f in findings) is (not fips_enabled())


def test_legacy_jwt_secret_is_reported(monkeypatch):
    from acp.core import posture

    monkeypatch.setenv("ACP_JWT_SECRET", "old-shared-secret")
    assert any("ACP_JWT_SECRET" in f for f in posture.findings(Settings()))


# ---------------------------------------------------------------- ECDSA P-256

def test_p256_signer_verifies_and_keys_are_told_apart_by_encoding():
    from acp.core.crypto import ECDSA_P256, EcdsaP256Signer

    seed = base64.b64encode(os.urandom(32)).decode()
    a, b = EcdsaP256Signer(seed, purpose="t"), EcdsaP256Signer(seed, purpose="t")
    assert a.algorithm == ECDSA_P256 and a.key_id == b.key_id and len(a.public_key) == 33
    sig = a.sign(b"m")
    assert len(base64.b64decode(sig)) == 64
    # one ring can hold keys of both algorithms (a deployment that changed algorithm)
    ed = Ed25519Signer(seed, purpose="t")
    ring = KeyRing([*a.verify_keys_b64(), *ed.verify_keys_b64()])
    assert ring.verify(a.key_id, b"m", sig) and ring.verify(b.key_id, b"m", b.sign(b"m"))
    assert ring.verify(ed.key_id, b"m", ed.sign(b"m"))
    assert not ring.verify(a.key_id, b"other", sig)
    assert not ring.verify(a.key_id, b"m", ed.sign(b"m"))
    assert not ring.verify(ed.key_id, b"m", sig)


def test_ledger_and_delegation_tokens_with_p256(session):
    import jwt as pyjwt

    cfg = Settings(signature_algorithm="ecdsa-p256",
                   ledger_signing_key_b64=base64.b64encode(os.urandom(32)).decode())
    signer = build_signer(cfg, purpose="t", seed_b64=cfg.ledger_signing_key_b64, transit_key=None)
    ledger = AuditLedger(signer)
    assert ledger.algorithm == "ECDSA-P256"
    for i in range(3):
        ledger.append(session, tenant_id="t1", event_type="E", actor={}, action="a",
                      inputs={"i": i})
    session.commit()
    assert ledger.verify(session, "t1")["ok"] is True

    issuer = DelegationIssuer(signer)
    out = issuer.issue(tenant_id="t1", subject="u", actor_agent_id="a", task_id=None,
                       scope_tools=["x"], audience=DelegationIssuer.AUDIENCE)
    assert pyjwt.get_unverified_header(out["token"])["alg"] == "ES256"
    assert issuer.validate(out["token"], tenant_id="t1")["sub"] == "u"
    # a standard JOSE library verifies the token from the published JWKS
    jwk = issuer.jwks()["keys"][0]
    assert jwk["kty"] == "EC" and jwk["crv"] == "P-256"
    key = pyjwt.PyJWK.from_dict(jwk).key
    assert pyjwt.decode(out["token"], key, algorithms=["ES256"],
                        audience=DelegationIssuer.AUDIENCE)["tenant"] == "t1"
    with pytest.raises(ValueError):
        build_signer(Settings(signature_algorithm="rsa"), purpose="t", seed_b64=None,
                     transit_key=None)


def test_transit_p256_key(vault, session):
    fake, client = vault
    fake.create_signing_key("acp-p256", "ecdsa-p256")
    signer = VaultTransitSigner(client, "acp-p256")
    assert signer.algorithm == "ECDSA-P256" and len(signer.public_key) == 33
    ledger = AuditLedger(signer)
    ledger.append(session, tenant_id="t1", event_type="E", actor={}, action="a", inputs={})
    session.commit()
    fake.rotate("acp-p256")
    rotated = AuditLedger(VaultTransitSigner(client, "acp-p256"))
    rotated.append(session, tenant_id="t1", event_type="E", actor={}, action="a", inputs={})
    session.commit()
    assert rotated.verify(session, "t1")["ok"] is True
