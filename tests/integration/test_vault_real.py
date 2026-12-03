"""Against a real Vault server (not the in-process fake).

Enabled by ACP_TEST_VAULT_ADDR and ACP_TEST_VAULT_TOKEN (CI starts a dev-mode
Vault). The dynamic-credential test also needs ACP_TEST_VAULT_PG_URL, a
PostgreSQL URL *as Vault reaches it*, plus ACP_TEST_POSTGRES_URL as the test
reaches it, so Vault can mint real database users.
"""

import os
import uuid

import pytest

ADDR = os.environ.get("ACP_TEST_VAULT_ADDR")
TOKEN = os.environ.get("ACP_TEST_VAULT_TOKEN")
pytestmark = pytest.mark.skipif(not (ADDR and TOKEN), reason="ACP_TEST_VAULT_ADDR not set")


@pytest.fixture(scope="module")
def vault():
    from acp.core.crypto import VaultClient

    client = VaultClient(ADDR, TOKEN)
    mounts = client.read("sys/mounts")
    mounts = mounts.get("data") or mounts
    if "transit/" not in mounts:
        client.write("sys/mounts/transit", {"type": "transit"})
    return client


def _key(vault, kind: str) -> str:
    name = f"acp-test-{kind}-{uuid.uuid4().hex[:8]}"
    vault.write(f"transit/keys/{name}", {"type": kind})
    return name


@pytest.mark.parametrize("kind,algorithm", [("ed25519", "Ed25519"),
                                            ("ecdsa-p256", "ECDSA-P256")])
def test_transit_signing_verifies_locally_and_survives_rotation(vault, kind, algorithm):
    from acp.core.crypto import KeyRing, VaultTransitSigner

    name = _key(vault, kind)
    signer = VaultTransitSigner(vault, name)
    assert signer.algorithm == algorithm
    old_sig = signer.sign(b"entry-hash-1")
    assert KeyRing(signer.verify_keys_b64()).verify(signer.key_id, b"entry-hash-1", old_sig)

    vault.write(f"transit/keys/{name}/rotate")
    rotated = VaultTransitSigner(vault, name)
    assert rotated.key_id != signer.key_id
    ring = KeyRing(rotated.verify_keys_b64())
    assert ring.verify(rotated.key_id, b"entry-hash-2", rotated.sign(b"entry-hash-2"))
    assert ring.verify(signer.key_id, b"entry-hash-1", old_sig)  # old version still verifies
    assert not ring.verify(rotated.key_id, b"entry-hash-1", old_sig)
    # the signer pinned before rotation keeps signing with the version it names
    assert ring.verify(signer.key_id, b"x", signer.sign(b"x"))


@pytest.mark.parametrize("kind", ["ed25519", "ecdsa-p256"])
def test_ledger_and_delegation_tokens_through_real_transit(vault, kind, tmp_path):
    from acp.core.crypto import VaultTransitSigner
    from acp.db import get_session_factory, init_db, reset_db_cache
    from acp.governance.audit import AuditLedger
    from acp.governance.delegation import DelegationIssuer

    reset_db_cache()
    url = f"sqlite:///{tmp_path}/v.db"
    init_db(url)
    signer = VaultTransitSigner(vault, _key(vault, kind))
    with get_session_factory(url)() as session:
        ledger = AuditLedger(signer)
        for i in range(3):
            ledger.append(session, tenant_id="t1", event_type="E", actor={}, action="a",
                          inputs={"i": i})
        session.commit()
        assert ledger.verify(session, "t1")["ok"] is True
    issuer = DelegationIssuer(signer)
    out = issuer.issue(tenant_id="t1", subject="u", actor_agent_id="a", task_id=None,
                       scope_tools=["x"], audience=DelegationIssuer.AUDIENCE)
    assert issuer.validate(out["token"], tenant_id="t1")["sub"] == "u"


def test_data_keys_wrapped_by_real_transit(vault):
    from acp.core.crypto import EnvelopeCipher, VaultTransitKeyWrapper

    name = f"acp-test-enc-{uuid.uuid4().hex[:8]}"
    vault.write(f"transit/keys/{name}", {"type": "aes256-gcm96"})
    cipher = EnvelopeCipher(wrapper=VaultTransitKeyWrapper(vault, name))
    wrapped = cipher.new_wrapped_key()
    assert wrapped.startswith("vault:")
    token = cipher.encrypt(wrapped, b"evidence")
    # a second process (fresh cache) can read it only by asking Vault to unwrap
    fresh = EnvelopeCipher(wrapper=VaultTransitKeyWrapper(vault, name))
    assert fresh.decrypt(wrapped, token) == b"evidence"
    other = f"acp-test-enc-{uuid.uuid4().hex[:8]}"
    vault.write(f"transit/keys/{other}", {"type": "aes256-gcm96"})
    assert EnvelopeCipher(wrapper=VaultTransitKeyWrapper(vault, other)).decrypt(
        wrapped, token) is None


def test_static_secret_read_at_call_time_and_wrong_token_fails_closed(vault):
    import httpx

    from acp.core.crypto import VaultClient
    from acp.governance.secrets import VaultSecretBroker

    tenant = f"t-{uuid.uuid4().hex[:6]}"
    broker = VaultSecretBroker(ADDR, vault=vault)
    assert broker.issue(tenant, "tool-1", tool_name="crm")["_credential"] == ""
    vault.write(f"secret/data/acp/tools/{tenant}/crm", {"data": {"credential": "s3cret-1"}})
    assert broker.issue(tenant, "tool-1", tool_name="crm")["_credential"] == "s3cret-1"
    vault.write(f"secret/data/acp/tools/{tenant}/crm", {"data": {"credential": "s3cret-2"}})
    assert broker.issue(tenant, "tool-1", tool_name="crm")["_credential"] == "s3cret-2"

    bad = VaultSecretBroker(ADDR, vault=VaultClient(ADDR, "not-a-token"))
    with pytest.raises(httpx.HTTPStatusError):
        bad.issue(tenant, "tool-1", tool_name="crm")


PG_FROM_VAULT = os.environ.get("ACP_TEST_VAULT_PG_URL")
PG_FROM_TEST = os.environ.get("ACP_TEST_POSTGRES_URL")


@pytest.mark.skipif(not (PG_FROM_VAULT and PG_FROM_TEST),
                    reason="ACP_TEST_VAULT_PG_URL / ACP_TEST_POSTGRES_URL not set")
def test_dynamic_database_credential_is_minted_then_revoked(vault):
    """Vault creates a real database user for one tool call; revoking the lease
    removes it, so the credential stops working."""
    from sqlalchemy import create_engine, text
    from sqlalchemy.engine import make_url
    from sqlalchemy.exc import OperationalError

    from acp.governance.secrets import VaultSecretBroker

    mounts = vault.read("sys/mounts")
    mounts = mounts.get("data") or mounts
    if "database/" not in mounts:
        vault.write("sys/mounts/database", {"type": "database"})
    target = make_url(PG_FROM_VAULT)
    vault.write("database/config/acp-test", {
        "plugin_name": "postgresql-database-plugin", "allowed_roles": "acp-reporting",
        "connection_url": f"postgresql://{{{{username}}}}:{{{{password}}}}@{target.host}:"
                          f"{target.port or 5432}/{target.database}?sslmode=disable",
        "username": target.username, "password": target.password})
    vault.write("database/roles/acp-reporting", {
        "db_name": "acp-test", "default_ttl": "5m", "max_ttl": "10m",
        "creation_statements": [
            "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' "
            "VALID UNTIL '{{expiration}}'"]})

    broker = VaultSecretBroker(ADDR, vault=vault, dynamic_paths="database/creds/")
    auth = {"vault": {"dynamic": "database/creds/acp-reporting"}}
    lease = broker.issue("t1", "tool-db", auth=auth)
    assert lease["dynamic"] is True
    username, password = lease["_credential_data"]["username"], lease["_credential"]
    assert username and password

    as_minted = make_url(PG_FROM_TEST).set(username=username, password=password)
    engine = create_engine(as_minted)
    with engine.connect() as conn:
        assert conn.execute(text("select current_user")).scalar() == username
    engine.dispose()

    broker.revoke(lease["lease_id"])
    engine = create_engine(as_minted)
    with pytest.raises(OperationalError):
        engine.connect()
    engine.dispose()

    # a path outside the allowlist is refused before Vault is asked
    with pytest.raises(PermissionError):
        broker.issue("t1", "tool-db", auth={"vault": {"dynamic": "sys/mounts"}})
