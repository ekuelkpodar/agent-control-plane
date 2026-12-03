"""Unit: audit ledger — chain, signatures, truncation, checkpoints, evidence."""

import json

import pytest
from sqlalchemy import create_engine, delete, text, update
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import sessionmaker

from acp.core.crypto import Ed25519Signer, EnvelopeCipher, KeyRing
from acp.core.utils import redact, sensitive_fields
from acp.db.guards import install_guards, remove_guards
from acp.db.models import AuditChainHead, AuditEntry, AuditPayload, Base, TenantDataKey
from acp.governance.audit import AuditLedger, entry_to_dict


@pytest.fixture()
def engine():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        install_guards(conn)
    return engine


@pytest.fixture()
def session(engine):
    s = sessionmaker(bind=engine)()
    yield s
    s.close()


def _append(ledger, session, **kw):
    kw.setdefault("tenant_id", "t1")
    kw.setdefault("event_type", "TaskCreated")
    kw.setdefault("actor", {"principal": "tester"})
    kw.setdefault("action", "test")
    return ledger.append(session, **kw)


def _as_db_admin(session):
    """Simulate an attacker with privileged database access: guards removed."""
    session.commit()
    remove_guards(session.connection())
    session.commit()


def test_chain_verifies(session):
    ledger = AuditLedger()
    for i in range(5):
        _append(ledger, session, inputs={"i": i})
    result = ledger.verify(session, "t1")
    assert result["ok"] is True and result["checked"] == 5 and result["first_break"] is None


def test_per_tenant_chains_independent(session):
    ledger = AuditLedger()
    _append(ledger, session, tenant_id="t1")
    _append(ledger, session, tenant_id="t2")
    row = _append(ledger, session, tenant_id="t1")
    assert row.tenant_seq == 2
    assert ledger.verify(session, "t1")["checked"] == 2
    assert ledger.verify(session, "t2")["checked"] == 1
    assert ledger.verify(session)["checked"] == 3


def test_database_rejects_update_and_delete(session):
    """Append-only is enforced by the database, not by convention."""
    ledger = AuditLedger()
    row = _append(ledger, session)
    session.commit()
    with pytest.raises(DatabaseError, match="append-only"):
        session.execute(update(AuditEntry).where(AuditEntry.seq == row.seq).values(result="x"))
    session.rollback()
    with pytest.raises(DatabaseError, match="append-only"):
        session.execute(delete(AuditEntry).where(AuditEntry.seq == row.seq))
    session.rollback()
    assert ledger.verify(session, "t1")["ok"] is True


def test_tamper_detected(session):
    ledger = AuditLedger()
    _append(ledger, session, inputs={"a": 1})
    row = _append(ledger, session, inputs={"a": 2})
    _append(ledger, session, inputs={"a": 3})
    _as_db_admin(session)
    session.execute(update(AuditEntry).where(AuditEntry.seq == row.seq).values(result="forged"))
    session.commit()
    result = ledger.verify(session, "t1")
    assert result["ok"] is False
    assert result["first_break"]["seq"] == row.seq
    assert "content-altered" in result["first_break"]["reason"]


def test_link_break_detected(session):
    ledger = AuditLedger()
    _append(ledger, session)
    row = _append(ledger, session)
    _as_db_admin(session)
    session.execute(update(AuditEntry).where(AuditEntry.seq == row.seq).values(prev_hash="0" * 64))
    session.commit()
    result = ledger.verify(session, "t1")
    assert result["ok"] is False
    assert "link-broken" in result["first_break"]["reason"]


def test_truncation_detected_by_chain_head(session):
    """Deleting the newest entries used to verify clean. The signed head catches it."""
    ledger = AuditLedger()
    for i in range(4):
        last = _append(ledger, session, inputs={"i": i})
    _as_db_admin(session)
    session.execute(delete(AuditEntry).where(AuditEntry.seq == last.seq))
    session.commit()
    result = ledger.verify(session, "t1")
    assert result["ok"] is False
    assert "truncated" in result["first_break"]["reason"]


def test_middle_deletion_detected_as_gap(session):
    ledger = AuditLedger()
    rows = [_append(ledger, session, inputs={"i": i}) for i in range(3)]
    _as_db_admin(session)
    session.execute(delete(AuditEntry).where(AuditEntry.seq == rows[1].seq))
    session.commit()
    assert "gap" in ledger.verify(session, "t1")["first_break"]["reason"]


def test_rollback_of_ledger_and_head_detected_by_external_checkpoint(session, tmp_path):
    """An admin who truncates the ledger AND restores an older, validly signed
    head is caught by a checkpoint held outside the database."""
    ledger = AuditLedger()
    _append(ledger, session, inputs={"i": 0})
    old = session.get(AuditChainHead, "t1")
    old_head = (old.entry_count, old.head_hash, old.signature, old.key_id)
    last = _append(ledger, session, inputs={"i": 1})
    assert ledger.publish_checkpoint(session, "t1", directory=str(tmp_path))["entry_count"] == 2
    assert ledger.publish_checkpoint(session, "t1", directory=str(tmp_path)) is None  # no-op
    _as_db_admin(session)
    session.execute(delete(AuditEntry).where(AuditEntry.seq == last.seq))
    session.execute(text("DELETE FROM audit_checkpoints"))
    head = session.get(AuditChainHead, "t1")
    head.entry_count, head.head_hash, head.signature, head.key_id = old_head
    session.commit()
    assert ledger.verify(session, "t1")["ok"] is True  # internally consistent again...
    result = ledger.verify(session, "t1", checkpoint_dir=str(tmp_path))
    assert result["ok"] is False  # ...but not against the external checkpoint
    assert "checkpoint mismatch" in result["first_break"]["reason"]


def test_key_rotation_old_entries_still_verify(session):
    old = Ed25519Signer(None, purpose="old")
    _append(AuditLedger(old), session, inputs={"n": 1})
    new_ledger = AuditLedger(Ed25519Signer(None, purpose="new"), KeyRing([old.public_key_b64]))
    row = _append(new_ledger, session, inputs={"n": 2})
    assert row.key_id == new_ledger.key_id != old.key_id
    assert new_ledger.verify(session, "t1")["ok"] is True
    # Without the retired key the old entry cannot be verified.
    assert AuditLedger(Ed25519Signer(None, purpose="x")).verify(session, "t1")["ok"] is False


def test_evidence_is_stored_encrypted_and_readable(session):
    ledger = AuditLedger(cipher=EnvelopeCipher(None))
    row = _append(ledger, session, inputs={"args": {"amount": 250, "password": "hunter2-hunter2"}})
    stored = session.get(AuditPayload, row.seq)
    assert "amount" not in stored.ciphertext and "hunter2" not in stored.ciphertext
    out = ledger.read_payload(session, "t1", row.seq)
    assert out["status"] == "ok" and out["digest_matches"] is True
    assert out["inputs"]["args"]["amount"] == 250
    assert out["inputs"]["args"]["password"]["__redacted__"] is True  # redacted before storage
    assert ledger.read_payload(session, "other-tenant", row.seq)["status"] == "not_found"


def test_erasure_keeps_chain_valid(session):
    ledger = AuditLedger(cipher=EnvelopeCipher(None))
    row = _append(ledger, session, inputs={"customer": "Jane Doe"})
    assert ledger.erase_payload(session, "t1", row.seq) is True
    assert ledger.read_payload(session, "t1", row.seq)["status"] == "absent"
    assert ledger.verify(session, "t1")["ok"] is True


def test_crypto_shredding_tenant_key(session):
    ledger = AuditLedger(cipher=EnvelopeCipher(None))
    row = _append(ledger, session, inputs={"customer": "Jane Doe"})
    session.delete(session.get(TenantDataKey, "t1"))
    session.flush()
    assert ledger.read_payload(session, "t1", row.seq)["status"] == "undecryptable"


def test_offline_verifier(session, tmp_path):
    from acp.cli.audit_verify import run

    ledger = AuditLedger()
    for i in range(3):
        _append(ledger, session, inputs={"i": i})
    rows = session.query(AuditEntry).order_by(AuditEntry.seq).all()
    export, keys = tmp_path / "export.jsonl", tmp_path / "keys.json"
    lines = [json.dumps({"type": "entry", **entry_to_dict(r)}) for r in rows]
    head = json.dumps({"type": "head", **ledger.checkpoint(session, "t1")})
    export.write_text("\n".join(lines + [head]) + "\n")
    keys.write_text(json.dumps({"keys": ledger.keyring.public_keys()}))
    assert run(str(export), str(keys), [])["ok"] is True
    # Drop the last entry from the export: the head exposes it.
    export.write_text("\n".join(lines[:-1] + [head]) + "\n")
    assert "truncated" in run(str(export), str(keys), [])["first_break"]["reason"]
    # Alter an entry.
    forged = json.loads(lines[1])
    forged["result"] = "forged"
    export.write_text("\n".join([lines[0], json.dumps(forged), lines[2], head]) + "\n")
    assert "content-altered" in run(str(export), str(keys), [])["first_break"]["reason"]


def test_redact_before_write():
    out = redact({"api_key": "sk-live-abcdef123456", "nested": {"token": "abc"}, "ok": 1})
    assert out["api_key"]["__redacted__"] is True
    assert "sk-live-abcdef123456" not in str(out)
    assert out["nested"]["token"]["__redacted__"] is True
    assert out["ok"] == 1


def test_inline_secret_shapes_scrubbed():
    out = redact({"note": "call with Bearer supersecret-token-123 now"})
    assert "supersecret-token-123" not in out["note"]
    assert "redacted" in out["note"]


def test_pii_patterns_scrubbed_but_ordinary_numbers_kept():
    out = redact({"note": "card 4111 1111 1111 1111, ssn 078-05-1120, order 1234567890123456, "
                          "iban DE89370400440532013000"})
    assert "4111" not in out["note"] and "078-05-1120" not in out["note"]
    assert "DE89370400440532013000" not in out["note"]
    assert "1234567890123456" in out["note"]  # fails the Luhn check: not a card number


def test_schema_declared_sensitive_fields_redacted():
    schema = {"type": "object", "properties": {
        "patient_name": {"type": "string", "x-sensitive": True},
        "ward": {"type": "string"}}}
    keys = sensitive_fields(schema)
    assert keys == {"patient_name"}
    out = redact({"patient_name": "Jane Doe", "ward": "B2"}, keys)
    assert out["patient_name"]["__redacted__"] is True and out["ward"] == "B2"


def test_inputs_stored_as_digest_only(session):
    ledger = AuditLedger()
    row = _append(ledger, session, inputs={"password": "hunter2-hunter2"})
    assert "hunter2" not in row.inputs_digest
    assert len(row.inputs_digest) == 64


def test_signature_verifies_origin(session):
    ledger = AuditLedger()
    row = _append(ledger, session)
    assert ledger.keyring.verify(row.key_id, row.entry_hash.encode(), row.signature)
    assert not ledger.keyring.verify(row.key_id, b"something else", row.signature)
