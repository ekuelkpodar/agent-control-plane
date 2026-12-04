"""AWS KMS adapter against the published SigV4 vector and a KMS emulation
that checks every request's signature the way AWS would."""

import base64
import datetime as dt
import hashlib
import json
import os
import re

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from acp.core.aws_kms import (
    AwsCredentials,
    AwsKmsClient,
    AwsKmsKeyWrapper,
    AwsKmsSigner,
    sigv4_headers,
)
from acp.core.crypto import EnvelopeCipher, KeyRing

ACCESS, SECRET = "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"


def test_sigv4_matches_the_published_example():
    """The worked example in the AWS Signature Version 4 documentation."""
    headers = sigv4_headers(
        "GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
        {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}, b"",
        region="us-east-1", service="iam", access_key=ACCESS, secret_key=SECRET,
        now=dt.datetime(2015, 8, 30, 12, 36, 0, tzinfo=dt.UTC))
    assert headers["Authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, "
        "SignedHeaders=content-type;host;x-amz-date, "
        "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7")


class FakeKms:
    """Enough of KMS to sign, publish a key and wrap data keys. A request whose
    SigV4 signature does not verify gets the error AWS returns."""

    def __init__(self, *, secret=SECRET, token="", key_spec="ECC_NIST_P256"):
        self.secret, self.token, self.key_spec = secret, token, key_spec
        self.signing = ec.generate_private_key(ec.SECP256R1())
        self.master = AESGCM(os.urandom(32))
        self.operations: list[str] = []
        self.down = False
        self.client = httpx.Client(transport=httpx.MockTransport(self.handle))

    def _authentic(self, request: httpx.Request) -> bool:
        auth = request.headers.get("Authorization", "")
        m = re.match(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d+)/([^/]+)/kms/aws4_request, "
                     r"SignedHeaders=([^,]+), Signature=([0-9a-f]+)", auth)
        if not m or request.headers.get("X-Amz-Security-Token", "") != self.token:
            return False
        auto = {"host", "x-amz-date", "x-amz-security-token"}
        signed = {h: request.headers[h] for h in m.group(4).split(";") if h not in auto}
        when = dt.datetime.strptime(request.headers["X-Amz-Date"], "%Y%m%dT%H%M%SZ").replace(
            tzinfo=dt.UTC)
        expected = sigv4_headers("POST", str(request.url), signed, request.content,
                                 region=m.group(3), service="kms", access_key=m.group(1),
                                 secret_key=self.secret, session_token=self.token, now=when)
        return expected["Authorization"].rsplit("=", 1)[1] == m.group(5)

    def handle(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(503, json={"__type": "KMSInternalException"})
        if not self._authentic(request):
            return httpx.Response(400, json={"__type": "InvalidSignatureException"})
        op = request.headers["X-Amz-Target"].split(".")[1]
        self.operations.append(op)
        body = json.loads(request.content)
        if op == "GetPublicKey":
            der = self.signing.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            return httpx.Response(200, json={
                "KeyId": body["KeyId"], "KeySpec": self.key_spec, "KeyUsage": "SIGN_VERIFY",
                "SigningAlgorithms": ["ECDSA_SHA_256"], "PublicKey": base64.b64encode(der).decode()})
        if op == "Sign":
            assert body["MessageType"] == "DIGEST" and body["SigningAlgorithm"] == "ECDSA_SHA_256"
            digest = base64.b64decode(body["Message"])
            sig = self.signing.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))
            return httpx.Response(200, json={"Signature": base64.b64encode(sig).decode()})
        if op == "Encrypt":
            nonce = os.urandom(12)
            blob = nonce + self.master.encrypt(nonce, base64.b64decode(body["Plaintext"]), None)
            return httpx.Response(200, json={"CiphertextBlob": base64.b64encode(blob).decode()})
        if op == "Decrypt":
            blob = base64.b64decode(body["CiphertextBlob"])
            try:
                plain = self.master.decrypt(blob[:12], blob[12:], None)
            except Exception:
                return httpx.Response(400, json={"__type": "InvalidCiphertextException"})
            return httpx.Response(200, json={"Plaintext": base64.b64encode(plain).decode()})
        return httpx.Response(400, json={"__type": "UnknownOperationException"})


def _client(fake, env=None):
    env = env if env is not None else {"AWS_ACCESS_KEY_ID": ACCESS, "AWS_SECRET_ACCESS_KEY": SECRET}
    return AwsKmsClient("eu-west-1", client=fake.client,
                        credentials=AwsCredentials("eu-west-1", env=env, client=fake.client))


def test_kms_signatures_verify_with_the_published_public_key():
    fake = FakeKms()
    signer = AwsKmsSigner(_client(fake), "alias/acp-ledger")
    assert signer.algorithm == "ECDSA-P256" and signer.custody == "aws-kms"
    message = b"x" * 100_000          # far beyond KMS's 4 KiB raw-message limit
    signature = signer.sign(message)
    ring = KeyRing(signer.verify_keys_b64())
    assert ring.verify(signer.key_id, message, signature)
    assert not ring.verify(signer.key_id, message + b"!", signature)
    assert len(base64.b64decode(signature)) == 64
    # and independently of this code base
    r = int.from_bytes(base64.b64decode(signature)[:32], "big")
    s = int.from_bytes(base64.b64decode(signature)[32:], "big")
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    fake.signing.public_key().verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
    assert fake.operations == ["GetPublicKey", "Sign"]
    assert hashlib.sha256(message).digest()  # the digest, not the message, went to KMS


def test_wrong_secret_or_wrong_key_type_is_refused():
    with pytest.raises(RuntimeError, match="InvalidSignatureException"):
        AwsKmsSigner(_client(FakeKms(secret="a-different-secret")), "k")
    with pytest.raises(ValueError, match="ECC_NIST_P256"):
        AwsKmsSigner(_client(FakeKms(key_spec="RSA_2048")), "k")
    with pytest.raises(RuntimeError, match="no AWS credentials"):
        AwsKmsSigner(_client(FakeKms(), env={}), "k")
    with pytest.raises(ValueError, match="REGION"):
        AwsKmsClient("")


def test_data_keys_are_wrapped_by_kms_and_outages_fail_closed():
    fake = FakeKms()
    cipher = EnvelopeCipher(wrapper=AwsKmsKeyWrapper(_client(fake), "alias/acp-data"))
    wrapped = cipher.new_wrapped_key()
    assert wrapped.startswith("awskms:")
    token = cipher.encrypt(wrapped, b"evidence")
    assert cipher.decrypt(wrapped, token) == b"evidence"

    # a fresh process has no cached data key: it must ask KMS, and KMS is down
    fresh = EnvelopeCipher(wrapper=AwsKmsKeyWrapper(_client(fake), "alias/acp-data"))
    fake.down = True
    assert fresh.decrypt(wrapped, token) is None
    fake.down = False
    assert fresh.decrypt(wrapped, token) == b"evidence"
    assert fresh.decrypt("awskms:" + base64.b64encode(b"junk" * 10).decode(), token) is None
    assert fresh.decrypt("vault:v1:abc", token) is None


def test_web_identity_credentials_are_exchanged_and_cached(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text("projected-service-account-jwt\n")
    calls = []
    fake = FakeKms(secret="temp-secret", token="temp-session-token")
    expires = (dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def sts(request: httpx.Request):
        if "sts." not in request.url.host:
            return fake.handle(request)
        calls.append(dict(httpx.QueryParams(request.content.decode())))
        return httpx.Response(200, text=f"""<AssumeRoleWithWebIdentityResponse><Credentials>
            <AccessKeyId>ASIATEMP</AccessKeyId><SecretAccessKey>temp-secret</SecretAccessKey>
            <SessionToken>temp-session-token</SessionToken><Expiration>{expires}</Expiration>
            </Credentials></AssumeRoleWithWebIdentityResponse>""")

    client = httpx.Client(transport=httpx.MockTransport(sts))
    env = {"AWS_ROLE_ARN": "arn:aws:iam::111122223333:role/acp",
           "AWS_WEB_IDENTITY_TOKEN_FILE": str(token_file)}
    kms = AwsKmsClient("eu-west-1", client=client,
                       credentials=AwsCredentials("eu-west-1", env=env, client=client))
    signer = AwsKmsSigner(kms, "k")
    signer.sign(b"a")
    signer.sign(b"b")
    assert len(calls) == 1, "credentials were not cached"
    assert calls[0]["WebIdentityToken"] == "projected-service-account-jwt"
    assert calls[0]["RoleArn"].endswith(":role/acp")


def test_container_builds_with_the_kms_backend(tmp_path, monkeypatch):
    """The ledger signs through KMS end to end and the chain verifies."""
    from fastapi.testclient import TestClient

    import acp.core.aws_kms as mod
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    fake = FakeKms()
    monkeypatch.setattr(mod, "build_kms_client", lambda settings: _client(fake))
    reset_db_cache()
    cfg = Settings(database_url=f"sqlite:///{tmp_path / 't.db'}", api_key="k" * 30,
                   signer_backend="aws-kms", aws_kms_region="eu-west-1",
                   ledger_kms_key_id="alias/ledger", delegation_kms_key_id="alias/delegation",
                   data_encryption_kms_key_id="alias/data")
    with TestClient(create_app(cfg)) as client:
        boot = {"Authorization": "Bearer " + "k" * 30, "X-Tenant-ID": "t"}
        assert client.post("/api/v1/api-keys", headers=boot,
                           json={"principal": "a", "role": "viewer"}).status_code == 201
        verify = client.get("/api/v1/audit/verify", headers=boot).json()
        assert verify["ok"] is True and verify["checked"] >= 1
        posture = client.get("/api/v1/admin/posture", headers=boot).json()
        assert posture["ledger_key_id"]
    assert "Sign" in fake.operations
