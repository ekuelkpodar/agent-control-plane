"""RFC 3161 trusted time on audit checkpoints, against OpenSSL acting as the TSA."""

import base64
import hashlib
import shutil
import subprocess
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from acp.governance.audit import AuditLedger, checkpoint_message
from acp.governance.timestamp import TimestampAuthority, TimestampError, build_request

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not available")


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, key, issuer, issuer_key, *, ca=False, eku=None, days=30):
    now = datetime.now(UTC)
    b = (x509.CertificateBuilder().subject_name(_name(subject)).issuer_name(_name(issuer))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=True)
    return b.sign(issuer_key, hashes.SHA256())


def _pem(obj):
    if isinstance(obj, x509.Certificate):
        return obj.public_bytes(serialization.Encoding.PEM)
    return obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


class OpenSSLTsa:
    """A TSA: answers RFC 3161 queries by running ``openssl ts -reply``."""

    def __init__(self, directory, *, key_type="rsa", eku=ExtendedKeyUsageOID.TIME_STAMPING):
        self.dir = directory
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ca = _cert("Test TSA Root", ca_key, "Test TSA Root", ca_key, ca=True)
        self.ca_key = ca_key
        tsa_key = (rsa.generate_private_key(public_exponent=65537, key_size=2048)
                   if key_type == "rsa" else ec.generate_private_key(ec.SECP256R1()))
        self.cert = _cert("Test TSA", tsa_key, "Test TSA Root", ca_key, eku=eku)
        (directory / "ca.crt").write_bytes(_pem(self.ca))
        (directory / "tsa.crt").write_bytes(_pem(self.cert))
        (directory / "tsa.key").write_bytes(_pem(tsa_key))
        (directory / "serial").write_text("01\n")
        (directory / "tsa.cnf").write_text(f"""
[ tsa ]
default_tsa = tsa_config
[ tsa_config ]
dir = {directory}
serial = $dir/serial
crypto_device = builtin
signer_cert = $dir/tsa.crt
certs = $dir/ca.crt
signer_key = $dir/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
""")
        self.calls = 0
        self.client = httpx.Client(transport=httpx.MockTransport(self._handle))

    def _handle(self, request):
        self.calls += 1
        assert request.headers["Content-Type"] == "application/timestamp-query"
        q, r = self.dir / f"q{self.calls}.tsq", self.dir / f"r{self.calls}.tsr"
        q.write_bytes(request.content)
        out = subprocess.run(["openssl", "ts", "-reply", "-config", str(self.dir / "tsa.cnf"),
                              "-queryfile", str(q), "-out", str(r)], capture_output=True, text=True)
        assert out.returncode == 0, out.stderr
        return httpx.Response(200, content=r.read_bytes(),
                              headers={"Content-Type": "application/timestamp-reply"})

    def authority(self, trust=None):
        return TimestampAuthority("http://tsa.test", _pem(trust or self.ca), client=self.client)


@pytest.fixture()
def tsa(tmp_path):
    return OpenSSLTsa(tmp_path)


@pytest.fixture()
def session(tmp_path):
    from acp.db import get_session_factory, init_db, reset_db_cache

    reset_db_cache()
    url = f"sqlite:///{tmp_path}/ts.db"
    init_db(url)
    with get_session_factory(url)() as s:
        yield s


def test_request_is_accepted_by_openssl(tmp_path):
    q = tmp_path / "q.tsq"
    q.write_bytes(build_request(hashlib.sha256(b"x").digest(), 12345))
    out = subprocess.run(["openssl", "ts", "-query", "-in", str(q), "-text"],
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "sha256" in out.stdout and "Certificate required: yes" in out.stdout


@pytest.mark.parametrize("key_type", ["rsa", "ec"])
def test_stamp_and_verify(tmp_path, key_type):
    tsa = OpenSSLTsa(tmp_path, key_type=key_type)
    authority = tsa.authority()
    stamp = authority.stamp(b"checkpoint bytes")
    assert stamp["tsa"] == "CN=Test TSA" and stamp["policy"] == "1.2.3.4.1"
    assert abs(datetime.fromisoformat(stamp["gen_time"]) - datetime.now(UTC)) < timedelta(minutes=2)
    assert authority.verify(stamp["token"], b"checkpoint bytes")["serial"] == stamp["serial"]
    # Pinning the TSA's own certificate instead of its CA also works.
    assert tsa.authority(trust=tsa.cert).verify(stamp["token"], b"checkpoint bytes")


def test_token_does_not_verify_for_other_content_or_when_tampered(tsa):
    authority = tsa.authority()
    token = authority.stamp(b"checkpoint bytes")["token"]
    with pytest.raises(TimestampError, match="imprint"):
        authority.verify(token, b"a different checkpoint")
    raw = bytearray(base64.b64decode(token))
    raw[-10] ^= 0x01  # inside the signature
    with pytest.raises(TimestampError):
        authority.verify(base64.b64encode(bytes(raw)).decode(), b"checkpoint bytes")


def test_untrusted_tsa_is_rejected(tsa, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    stranger = OpenSSLTsa(other)
    token = stranger.authority().stamp(b"m")["token"]
    with pytest.raises(TimestampError, match="not trusted"):
        tsa.authority().verify(token, b"m")


def test_certificate_without_timestamping_usage_is_rejected(tmp_path):
    # OpenSSL itself refuses to sign with such a certificate, so build the
    # check from the other side: a valid token, verified against a signer
    # certificate whose usage is wrong, must fail on that ground.
    tsa = OpenSSLTsa(tmp_path)
    token = tsa.authority().stamp(b"m")["token"]
    import acp.governance.timestamp as ts

    original = ts.OID_EKU_TIMESTAMPING
    ts.OID_EKU_TIMESTAMPING = "1.3.6.1.5.5.7.3.1"  # serverAuth
    try:
        with pytest.raises(TimestampError, match="not a time-stamping certificate"):
            tsa.authority().verify(token, b"m")
    finally:
        ts.OID_EKU_TIMESTAMPING = original


def test_garbage_and_refusals_fail_cleanly(tsa):
    authority = tsa.authority()
    for junk in (b"", b"\x30\x03\x02\x01\x00", b"not der at all"):
        with pytest.raises(TimestampError):
            authority.verify(base64.b64encode(junk).decode(), b"m")
    refused = bytes.fromhex("3005300302" "0102")  # PKIStatusInfo{status=2 rejection}
    with pytest.raises(TimestampError, match="refused"):
        authority.verify(base64.b64encode(refused).decode(), b"m")


def test_checkpoints_carry_trusted_time_and_verify(tsa, session, tmp_path):
    ledger = AuditLedger(tsa=tsa.authority())
    for i in range(3):
        ledger.append(session, tenant_id="t1", event_type="E", actor={}, action="a", inputs={"i": i})
    cp = ledger.publish_checkpoint(session, "t1", directory=str(tmp_path / "worm"))
    session.commit()
    assert cp["tsa_token"] and cp["tsa_time"]
    out = ledger.verify(session, "t1", checkpoint_dir=str(tmp_path / "worm"))
    assert out["ok"] and out["timestamped_checkpoints"] == 2  # database copy + external copy
    assert out["latest_trusted_time"]["t1"] == cp["tsa_time"]


def test_backdated_checkpoint_is_detected(tsa, session, tmp_path):
    """A token belongs to one signed checkpoint; it cannot be moved to another."""
    from acp.governance.audit import verify_chain

    ledger = AuditLedger(tsa=tsa.authority())
    ledger.append(session, tenant_id="t1", event_type="E", actor={}, action="a", inputs={})
    first = ledger.publish_checkpoint(session, "t1")
    ledger.append(session, tenant_id="t1", event_type="E", actor={}, action="a", inputs={})
    second = ledger.publish_checkpoint(session, "t1")
    session.commit()
    forged = {**second, "tsa_token": first["tsa_token"]}  # claim the earlier time
    out = verify_chain([], ledger.keyring, checkpoints=[forged], tsa=ledger.tsa)
    assert out["ok"] is False and "time-stamp invalid" in out["first_break"]["reason"]
    assert checkpoint_message(first) != checkpoint_message(second)


def test_tsa_outage_does_not_stop_checkpointing(session, tmp_path, tsa, caplog):
    def down(request):
        raise httpx.ConnectError("tsa unreachable")

    authority = TimestampAuthority("http://tsa.test", _pem(tsa.ca),
                                   client=httpx.Client(transport=httpx.MockTransport(down)))
    ledger = AuditLedger(tsa=authority)
    ledger.append(session, tenant_id="t1", event_type="E", actor={}, action="a", inputs={})
    cp = ledger.publish_checkpoint(session, "t1", directory=str(tmp_path / "worm"))
    assert cp is not None and "tsa_token" not in cp
    assert "published without trusted time" in caplog.text


def test_offline_verifier_checks_and_can_require_timestamps(tsa, session, tmp_path):
    import json

    from acp.cli.audit_verify import run
    from acp.governance.audit import entry_to_dict

    stamped = AuditLedger(tsa=tsa.authority())
    stamped.append(session, tenant_id="t1", event_type="E", actor={}, action="a", inputs={})
    stamped.publish_checkpoint(session, "t1", directory=str(tmp_path / "worm"))
    session.commit()
    from sqlalchemy import select

    from acp.db.models import AuditEntry

    export = tmp_path / "ledger.ndjson"
    export.write_text("\n".join(json.dumps(entry_to_dict(e))
                                for e in session.execute(select(AuditEntry)).scalars()))
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps({"keys": stamped.keyring.public_keys()}))
    certs = tmp_path / "tsa-trust.pem"
    certs.write_bytes(_pem(tsa.ca))
    cps = [str(p) for p in (tmp_path / "worm").glob("*.jsonl")]

    out = run(str(export), str(keys), cps, tsa_certs=str(certs), require_timestamps=True)
    assert out["ok"] and out["timestamped_checkpoints"] == 1

    # A checkpoint stripped of its token fails when timestamps are required.
    bare = tmp_path / "bare.jsonl"
    rec = json.loads(open(cps[0]).readline())
    rec.pop("tsa_token")
    bare.write_text(json.dumps(rec) + "\n")
    out = run(str(export), str(keys), [str(bare)], tsa_certs=str(certs), require_timestamps=True)
    assert out["ok"] is False


def _crl(tsa, revoked=(), *, issuer_key=None, when=None, reason=None):
    now = datetime.now(UTC)
    b = (x509.CertificateRevocationListBuilder().issuer_name(_name("Test TSA Root"))
         .last_update(now - timedelta(minutes=1)).next_update(now + timedelta(days=7)))
    for serial in revoked:
        r = (x509.RevokedCertificateBuilder().serial_number(serial)
             .revocation_date(when or now - timedelta(hours=1)))
        if reason:
            r = r.add_extension(x509.CRLReason(reason), critical=False)
        b = b.add_revoked_certificate(r.build())
    return b.sign(issuer_key or tsa.ca_key, hashes.SHA256()).public_bytes(
        serialization.Encoding.PEM)


def test_revoked_tsa_certificate_is_rejected(tsa):
    plain = tsa.authority()
    stamp = plain.stamp(b"m")

    def verify(crl):
        return TimestampAuthority(None, _pem(tsa.ca), crl_data=crl).verify(stamp["token"], b"m")

    # A current CRL that does not list the signer: accepted.
    assert verify(_crl(tsa))["serial"] == stamp["serial"]
    assert verify(_crl(tsa, [12345]))["serial"] == stamp["serial"]
    # Revoked before the token was issued: refused.
    with pytest.raises(TimestampError, match="revoked before"):
        verify(_crl(tsa, [tsa.cert.serial_number]))
    # Revoked afterwards for an ordinary reason: the earlier timestamp stands...
    later = datetime.now(UTC) + timedelta(hours=1)
    assert verify(_crl(tsa, [tsa.cert.serial_number], when=later))["serial"] == stamp["serial"]
    # ...but not when the key was compromised.
    with pytest.raises(TimestampError, match="key compromise"):
        verify(_crl(tsa, [tsa.cert.serial_number], when=later,
                    reason=x509.ReasonFlags.key_compromise))


def test_crl_must_be_trusted_and_must_cover_the_signer(tsa):
    stamp = tsa.authority().stamp(b"m")
    forged_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(TimestampError, match="not signed by a pinned"):
        TimestampAuthority(None, _pem(tsa.ca), crl_data=_crl(tsa, issuer_key=forged_key)).verify(
            stamp["token"], b"m")
    # A CRL from some other issuer does not count as having checked.
    now = datetime.now(UTC)
    other = (x509.CertificateRevocationListBuilder().issuer_name(_name("Someone Else"))
             .last_update(now).next_update(now + timedelta(days=1))
             .sign(forged_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    with pytest.raises(TimestampError, match="no CRL covers"):
        TimestampAuthority(None, _pem(tsa.ca), crl_data=other).verify(stamp["token"], b"m")
    # New tokens are refused too once the certificate is on the list.
    revoking = TimestampAuthority("http://tsa.test", _pem(tsa.ca), client=tsa.client,
                                  crl_data=_crl(tsa, [tsa.cert.serial_number]))
    with pytest.raises(TimestampError, match="revoked"):
        revoking.stamp(b"n")
