"""AWS KMS as the key custodian: signing keys and the data-key wrapping key
stay in KMS (and, with a custom key store, in an HSM).

No AWS SDK is used: requests are signed here with Signature Version 4 and
sent with httpx. Credentials come from the standard environment variables or,
on Kubernetes, from the pod's projected service-account token (IRSA / web
identity). ``ACP_AWS_KMS_ENDPOINT`` selects a VPC or FIPS endpoint.

This adapter has been tested against a KMS emulation in this repository and
the published SigV4 test vector, not against AWS itself.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import re
import threading
from urllib.parse import quote, urlsplit

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
)

log = logging.getLogger(__name__)
ECDSA_P256 = "ECDSA-P256"


def _hmac(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode(), hashlib.sha256).digest()


def sigv4_headers(method: str, url: str, headers: dict[str, str], body: bytes, *, region: str,
                  service: str, access_key: str, secret_key: str, session_token: str = "",
                  now: dt.datetime | None = None) -> dict[str, str]:
    """``headers`` plus the Signature Version 4 ``Authorization`` for the request."""
    now = now or dt.datetime.now(dt.UTC)
    amz_date, date = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    parts = urlsplit(url)
    out = {**headers, "Host": parts.netloc, "X-Amz-Date": amz_date}
    if session_token:
        out["X-Amz-Security-Token"] = session_token
    canonical_headers = sorted((k.lower(), " ".join(str(v).split())) for k, v in out.items())
    signed = ";".join(k for k, _ in canonical_headers)
    query = "&".join(sorted(
        f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}"
        for k, _, v in (pair.partition("=") for pair in parts.query.split("&") if pair)))
    canonical = "\n".join([
        method.upper(), quote(parts.path or "/", safe="/-_.~"), query,
        "".join(f"{k}:{v}\n" for k, v in canonical_headers), signed,
        hashlib.sha256(body).hexdigest()])
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    key = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret_key).encode(), date), region), service),
                "aws4_request")
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    out["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
                            f"SignedHeaders={signed}, Signature={signature}")
    return out


class AwsCredentials:
    """Static keys from the environment, or short-lived ones exchanged for the
    pod's web identity token and refreshed before they expire."""

    def __init__(self, region: str, *, env=None, client=None):
        self._env = env if env is not None else os.environ
        self._region = region
        self._client = client
        self._lock = threading.Lock()
        self._cached: tuple[str, str, str] | None = None
        self._expires: dt.datetime | None = None

    def _http(self):
        import httpx

        return self._client or httpx

    def get(self) -> tuple[str, str, str]:
        env = self._env
        if env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"):
            return (env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                    env.get("AWS_SESSION_TOKEN", ""))
        role, token_file = env.get("AWS_ROLE_ARN"), env.get("AWS_WEB_IDENTITY_TOKEN_FILE")
        if not (role and token_file):
            raise RuntimeError("no AWS credentials: set AWS_ACCESS_KEY_ID and "
                               "AWS_SECRET_ACCESS_KEY, or run with a web identity "
                               "(AWS_ROLE_ARN and AWS_WEB_IDENTITY_TOKEN_FILE)")
        with self._lock:
            now = dt.datetime.now(dt.UTC)
            if self._cached and self._expires and now < self._expires - dt.timedelta(minutes=5):
                return self._cached
            with open(token_file, encoding="utf-8") as fh:
                token = fh.read().strip()
            endpoint = env.get("AWS_STS_ENDPOINT") or f"https://sts.{self._region}.amazonaws.com/"
            resp = self._http().post(endpoint, data={
                "Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15",
                "RoleArn": role, "RoleSessionName": "agent-control-plane",
                "WebIdentityToken": token}, timeout=10.0)
            resp.raise_for_status()

            def field(name: str) -> str:
                m = re.search(rf"<{name}>([^<]+)</{name}>", resp.text)
                if not m:
                    raise RuntimeError(f"STS response has no {name}")
                return m.group(1)

            self._cached = (field("AccessKeyId"), field("SecretAccessKey"), field("SessionToken"))
            self._expires = dt.datetime.fromisoformat(field("Expiration").replace("Z", "+00:00"))
            return self._cached


class AwsKmsClient:
    def __init__(self, region: str, *, endpoint: str | None = None, credentials=None,
                 client=None, timeout: float = 10.0):
        if not region:
            raise ValueError("ACP_AWS_KMS_REGION is required for the aws-kms backend")
        self.region = region
        self.endpoint = (endpoint or f"https://kms.{region}.amazonaws.com").rstrip("/") + "/"
        self._credentials = credentials or AwsCredentials(region, client=client)
        self._client = client
        self._timeout = timeout

    def call(self, operation: str, body: dict) -> dict:
        import httpx

        payload = json.dumps(body).encode()
        access, secret, token = self._credentials.get()
        headers = sigv4_headers(
            "POST", self.endpoint,
            {"Content-Type": "application/x-amz-json-1.1",
             "X-Amz-Target": f"TrentService.{operation}"},
            payload, region=self.region, service="kms", access_key=access, secret_key=secret,
            session_token=token)
        resp = (self._client or httpx).post(self.endpoint, content=payload, headers=headers,
                                            timeout=self._timeout)
        if resp.status_code >= 400:
            try:
                kind = resp.json().get("__type", "")
            except ValueError:
                kind = ""
            raise RuntimeError(f"AWS KMS {operation} failed: HTTP {resp.status_code} {kind}")
        return resp.json()


class AwsKmsSigner:
    """Signs with an asymmetric KMS key (ECC_NIST_P256, ECDSA_SHA_256).

    The message is hashed here and KMS signs the digest, so messages of any
    size work. Rotating means a new KMS key: point the setting at it and add
    the old public key to ``ACP_LEDGER_VERIFY_KEYS_B64``.
    """

    custody = "aws-kms"
    ephemeral = False
    algorithm = ECDSA_P256

    def __init__(self, kms: AwsKmsClient, key: str):
        self._kms, self._key = kms, key
        info = kms.call("GetPublicKey", {"KeyId": key})
        if info.get("KeySpec") != "ECC_NIST_P256" or info.get("KeyUsage") != "SIGN_VERIFY" \
                or "ECDSA_SHA_256" not in (info.get("SigningAlgorithms") or []):
            raise ValueError(f"AWS KMS key {key!r} must be an ECC_NIST_P256 key for SIGN_VERIFY")
        public = load_der_public_key(base64.b64decode(info["PublicKey"]))
        if not isinstance(public, ec.EllipticCurvePublicKey):
            raise ValueError(f"AWS KMS key {key!r} is not an elliptic-curve key")
        self.public_key = public.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
        self.public_key_b64 = base64.b64encode(self.public_key).decode()
        from acp.core.crypto import key_id_for

        self.key_id = key_id_for(self.public_key)

    def sign(self, message: bytes) -> str:
        out = self._kms.call("Sign", {
            "KeyId": self._key, "MessageType": "DIGEST", "SigningAlgorithm": "ECDSA_SHA_256",
            "Message": base64.b64encode(hashlib.sha256(message).digest()).decode()})
        r, s = decode_dss_signature(base64.b64decode(out["Signature"]))
        return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()

    def verify_keys_b64(self) -> list[str]:
        return [self.public_key_b64]


class AwsKmsKeyWrapper:
    """Wraps data keys with a symmetric KMS key. Wrapped form: ``awskms:<base64>``."""

    ephemeral = False
    PREFIX = "awskms:"

    def __init__(self, kms: AwsKmsClient, key: str):
        self._kms, self._key = kms, key

    def wrap(self, data_key: bytes) -> str:
        out = self._kms.call("Encrypt", {"KeyId": self._key,
                                         "Plaintext": base64.b64encode(data_key).decode()})
        return self.PREFIX + out["CiphertextBlob"]

    def unwrap(self, wrapped: str) -> bytes | None:
        if not wrapped.startswith(self.PREFIX):
            log.error("data key was not wrapped by AWS KMS")
            return None
        try:
            out = self._kms.call("Decrypt", {"KeyId": self._key,
                                             "CiphertextBlob": wrapped[len(self.PREFIX):]})
        except Exception as exc:
            log.error("AWS KMS could not unwrap a data key: %s", exc)
            return None
        return base64.b64decode(out["Plaintext"])


def build_kms_client(settings) -> AwsKmsClient:
    return AwsKmsClient(settings.aws_kms_region, endpoint=settings.aws_kms_endpoint or None)
