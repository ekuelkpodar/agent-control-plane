"""RFC 3161 trusted time-stamping for audit checkpoints.

A checkpoint signed only by this service proves what the service says and
when *it* says it. A time-stamp token from an external Time-Stamping Authority
(TSA) over the checkpoint proves, to anyone who trusts that TSA, that the
checkpoint existed no later than the TSA's ``genTime`` -- which this service
cannot forge or back-date.

Scope of this implementation
    * Builds a ``TimeStampReq`` (SHA-256, nonce, certReq) and posts it to the TSA.
    * Verifies the ``TimeStampResp``: status, the message imprint and nonce,
      the CMS signature over the signed attributes, the ``messageDigest``
      attribute against the TSTInfo, that the signing certificate carries the
      timeStamping extended key usage and was valid at ``genTime``, and that it
      is trusted.
    * Trust is by pinning: the signer certificate must be in the configured
      PEM bundle or be issued directly by a certificate in it. There is no
      general path building and no revocation checking; pin the TSA's own
      certificate (or its issuing CA) and replace it when the TSA rotates.

DER is handled by the small reader/writer below so no ASN.1 dependency is
needed; all cryptography is delegated to ``cryptography``.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509 import ocsp

log = logging.getLogger(__name__)

OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TST_INFO = "1.2.840.113549.1.9.16.1.4"
OID_ATTR_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_ATTR_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_EKU_TIMESTAMPING = "1.3.6.1.5.5.7.3.8"
_HASHES = {OID_SHA256: hashes.SHA256, OID_SHA384: hashes.SHA384, OID_SHA512: hashes.SHA512}
# signatureAlgorithm OID -> hash it implies (None: take SignerInfo.digestAlgorithm)
_RSA_SIG = {"1.2.840.113549.1.1.1": None, "1.2.840.113549.1.1.11": hashes.SHA256,
            "1.2.840.113549.1.1.12": hashes.SHA384, "1.2.840.113549.1.1.13": hashes.SHA512}
_ECDSA_SIG = {"1.2.840.10045.4.3.2": hashes.SHA256, "1.2.840.10045.4.3.3": hashes.SHA384,
              "1.2.840.10045.4.3.4": hashes.SHA512}
OID_ED25519 = "1.3.101.112"


class TimestampError(Exception):
    pass


# ---------------------------------------------------------------- minimal DER

def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def der_int(value: int) -> bytes:
    raw = value.to_bytes(value.bit_length() // 8 + 1, "big", signed=True)
    return tlv(0x02, raw)


def der_oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out.extend(reversed(chunk))
    return tlv(0x06, bytes(out))


def _read(data: bytes, pos: int = 0) -> tuple[int, bytes, int, int]:
    """Returns (tag, content, start, end) of the TLV at ``pos``."""
    try:
        tag = data[pos]
        first = data[pos + 1]
        idx = pos + 2
        if first & 0x80:
            n = first & 0x7F
            if n == 0 or n > 4:
                raise TimestampError("unsupported DER length")
            length = int.from_bytes(data[idx:idx + n], "big")
            idx += n
        else:
            length = first
        end = idx + length
        if end > len(data):
            raise TimestampError("truncated DER")
        return tag, data[idx:end], pos, end
    except IndexError as exc:
        raise TimestampError("truncated DER") from exc


def _children(content: bytes) -> list[tuple[int, bytes, bytes]]:
    """(tag, content, raw TLV) for each element of a constructed value."""
    out, pos = [], 0
    while pos < len(content):
        tag, inner, start, end = _read(content, pos)
        out.append((tag, inner, content[start:end]))
        pos = end
    return out


def _oid(content: bytes) -> str:
    first = content[0]
    parts = [first // 40 if first < 80 else 2, first % 40 if first < 80 else first - 80]
    value = 0
    for b in content[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _expect(item: tuple[int, bytes, bytes], tag: int, what: str) -> bytes:
    if item[0] != tag:
        raise TimestampError(f"malformed time-stamp response: expected {what}")
    return item[1]


def _generalized_time(content: bytes) -> datetime:
    text = content.decode("ascii")
    if not text.endswith("Z"):
        raise TimestampError("genTime is not UTC")
    body = text[:-1]
    fmt = "%Y%m%d%H%M%S.%f" if "." in body else "%Y%m%d%H%M%S"
    return datetime.strptime(body, fmt).replace(tzinfo=UTC)


# ---------------------------------------------------------------- request / response

def build_request(digest: bytes, nonce: int) -> bytes:
    imprint = tlv(0x30, tlv(0x30, der_oid(OID_SHA256) + tlv(0x05, b"")) + tlv(0x04, digest))
    return tlv(0x30, der_int(1) + imprint + der_int(nonce) + tlv(0x01, b"\xff"))


def _load_trusted(pem: bytes) -> list[x509.Certificate]:
    return x509.load_pem_x509_certificates(pem)


def _verify_signature(cert: x509.Certificate, sig_oid: str, digest_oid: str,
                      signature: bytes, message: bytes) -> None:
    key = cert.public_key()
    try:
        if sig_oid in _RSA_SIG and isinstance(key, rsa.RSAPublicKey):
            algo = (_RSA_SIG[sig_oid] or _HASHES[digest_oid])()
            key.verify(signature, message, padding.PKCS1v15(), algo)
        elif sig_oid in _ECDSA_SIG and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, message, ec.ECDSA(_ECDSA_SIG[sig_oid]()))
        elif sig_oid == OID_ED25519 and isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, message)
        else:
            raise TimestampError(f"unsupported time-stamp signature algorithm {sig_oid}")
    except InvalidSignature as exc:
        raise TimestampError("time-stamp signature is invalid") from exc
    except KeyError as exc:
        raise TimestampError(f"unsupported digest algorithm {digest_oid}") from exc


def _trusted(cert: x509.Certificate, anchors: list[x509.Certificate]) -> bool:
    fingerprint = cert.fingerprint(hashes.SHA256())
    for anchor in anchors:
        if anchor.fingerprint(hashes.SHA256()) == fingerprint:
            return True
        try:
            cert.verify_directly_issued_by(anchor)
            return True
        except Exception:
            continue
    return False


def load_crls(data: bytes) -> list[x509.CertificateRevocationList]:
    """CRLs from a file holding one DER CRL or any number of PEM CRLs."""
    marker = b"-----BEGIN X509 CRL-----"
    if marker not in data:
        return [x509.load_der_x509_crl(data)]
    return [x509.load_pem_x509_crl(marker + chunk) for chunk in data.split(marker)[1:]]


def check_revocation(cert: x509.Certificate, gen_time: datetime,
                     anchors: list[x509.Certificate],
                     crls: list[x509.CertificateRevocationList]) -> None:
    """Refuse a token whose signing certificate was revoked when it signed.

    A CRL counts only if a pinned certificate signed it. A timestamp made
    before the revocation date stays valid, as RFC 3161 intends, unless the
    reason is key compromise (the date of a compromise is not trustworthy).
    When CRLs are supplied, one of them must cover the signer's issuer: a
    missing list is an error, not a pass.
    """
    covered = False
    for crl in crls:
        if crl.issuer != cert.issuer:
            continue
        issuer = next((a for a in anchors if a.subject == crl.issuer
                       and crl.is_signature_valid(a.public_key())), None)
        if issuer is None:
            raise TimestampError("a CRL for the TSA's issuer is not signed by a pinned certificate")
        covered = True
        revoked = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
        if revoked is None:
            continue
        try:
            reason = revoked.extensions.get_extension_for_class(x509.CRLReason).value.reason
        except x509.ExtensionNotFound:
            reason = None
        compromised = reason in (x509.ReasonFlags.key_compromise, x509.ReasonFlags.ca_compromise)
        if compromised or revoked.revocation_date_utc <= gen_time:
            raise TimestampError(
                "time-stamp signing certificate was revoked"
                + (" (key compromise)" if compromised else " before the token was issued"))
    if not covered:
        raise TimestampError("no CRL covers the time-stamp signer's issuer")


OID_EKU_OCSP_SIGNING = "1.3.6.1.5.5.7.3.9"
# How far a response's validity window may sit from the token's time. A
# responder may hand out a response it produced earlier, and the response is
# fetched just after the token is made.
OCSP_SLACK = timedelta(days=1)
OCSP_DEFAULT_LIFETIME = timedelta(days=7)


def _issuer_of(cert: x509.Certificate, anchors: list[x509.Certificate]) -> x509.Certificate:
    for a in anchors:
        if a.subject != cert.issuer:
            continue
        try:
            cert.verify_directly_issued_by(a)
        except Exception as exc:  # wrong key, or an unsupported algorithm
            log.debug("pinned certificate did not issue the TSA certificate: %s", exc)
            continue
        return a
    raise TimestampError("the TSA certificate's issuer is not in the pinned bundle, so its "
                         "revocation status cannot be checked")


def ocsp_url(cert: x509.Certificate) -> str | None:
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except x509.ExtensionNotFound:
        return None
    for desc in aia:
        if desc.access_method == x509.AuthorityInformationAccessOID.OCSP:
            url = desc.access_location.value
            if isinstance(url, str) and url.lower().startswith(("http://", "https://")):
                return url
    return None


def build_ocsp_request(cert: x509.Certificate, issuer: x509.Certificate) -> bytes:
    # SHA-1 here only names the certificate (RFC 6960 CertID); it is the one
    # identifier every responder accepts and carries no security weight.
    builder = ocsp.OCSPRequestBuilder().add_certificate(cert, issuer, hashes.SHA1())  # nosec B303
    return builder.build().public_bytes(Encoding.DER)


def _key_bytes(cert: x509.Certificate) -> bytes:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return key.public_bytes(Encoding.DER, PublicFormat.PKCS1)
    if isinstance(key, ec.EllipticCurvePublicKey):
        return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def _signed_by(signer: x509.Certificate, signature: bytes, data: bytes, algorithm) -> bool:
    key = signer.public_key()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, data, padding.PKCS1v15(), algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(signature, data, ec.ECDSA(algorithm))
        elif isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, data)
        else:
            return False
    except InvalidSignature:
        return False
    return True


def check_ocsp(cert: x509.Certificate, gen_time: datetime, anchors: list[x509.Certificate],
               response_der: bytes) -> dict[str, Any]:
    """Check an OCSP response for the TSA certificate, offline.

    The response must be signed by the certificate's issuer (a pinned
    certificate) or by a responder that issuer delegated to, must be about
    this certificate, and must be current around the token's time. ``good``
    passes. ``revoked`` passes only if the revocation came after the token
    and was not a key compromise, the same rule as for CRLs.
    """
    try:
        resp = ocsp.load_der_ocsp_response(response_der)
    except ValueError as exc:
        raise TimestampError(f"OCSP response could not be parsed: {exc}") from exc
    if resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
        raise TimestampError(f"OCSP responder answered {resp.response_status.name}")
    issuer = _issuer_of(cert, anchors)
    algorithm = resp.signature_hash_algorithm
    if algorithm is None or isinstance(algorithm, hashes.SHA1 | hashes.MD5):
        raise TimestampError("OCSP response is signed with an unacceptable hash")
    signer = None
    if _signed_by(issuer, resp.signature, resp.tbs_response_bytes, algorithm):
        signer = issuer
    else:
        for delegate in resp.certificates:
            try:
                delegate.verify_directly_issued_by(issuer)
                eku = delegate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            except Exception as exc:
                log.debug("certificate in the OCSP response is not a delegated responder: %s", exc)
                continue
            if OID_EKU_OCSP_SIGNING not in {u.dotted_string for u in eku}:
                continue
            if not delegate.not_valid_before_utc <= resp.produced_at_utc \
                    <= delegate.not_valid_after_utc:
                continue
            if _signed_by(delegate, resp.signature, resp.tbs_response_bytes, algorithm):
                signer = delegate
                break
    if signer is None:
        raise TimestampError("OCSP response is not signed by the TSA certificate's issuer "
                             "or a responder it delegated to")
    single = next((r for r in resp.responses if r.serial_number == cert.serial_number), None)
    if single is None:
        raise TimestampError("OCSP response is not about the time-stamp signing certificate")
    name_hash = hashes.Hash(single.hash_algorithm)
    name_hash.update(issuer.subject.public_bytes())
    key_hash = hashes.Hash(single.hash_algorithm)
    key_hash.update(_key_bytes(issuer))
    if single.issuer_name_hash != name_hash.finalize() \
            or single.issuer_key_hash != key_hash.finalize():
        raise TimestampError("OCSP response is about a certificate from a different issuer")
    this_update = single.this_update_utc
    next_update = single.next_update_utc or this_update + OCSP_DEFAULT_LIFETIME
    if this_update > gen_time + OCSP_SLACK or next_update < gen_time - OCSP_SLACK:
        raise TimestampError("OCSP response is not current for the token's time")
    status = single.certificate_status
    if status == ocsp.OCSPCertStatus.REVOKED:
        compromised = single.revocation_reason in (x509.ReasonFlags.key_compromise,
                                                   x509.ReasonFlags.ca_compromise)
        if compromised or single.revocation_time_utc <= gen_time:
            raise TimestampError(
                "time-stamp signing certificate was revoked"
                + (" (key compromise)" if compromised else " before the token was issued"))
    elif status != ocsp.OCSPCertStatus.GOOD:
        raise TimestampError("OCSP responder does not know the time-stamp signing certificate")
    return {"status": status.name.lower(), "this_update": this_update.isoformat(),
            "responder": signer.subject.rfc4514_string()}


def verify_token(token_der: bytes, digest: bytes, anchors: list[x509.Certificate], *,
                 nonce: int | None = None,
                 crls: list[x509.CertificateRevocationList] | None = None,
                 ocsp_response: bytes | None = None) -> dict[str, Any]:
    info, cert = _verify_token(token_der, digest, anchors, nonce=nonce, crls=crls)
    if ocsp_response:
        info["ocsp"] = check_ocsp(cert, datetime.fromisoformat(info["gen_time"]), anchors,
                                  ocsp_response)
    return info


def _verify_token(token_der: bytes, digest: bytes, anchors: list[x509.Certificate], *,
                 nonce: int | None = None,
                 crls: list[x509.CertificateRevocationList] | None = None) -> dict[str, Any]:
    """Verify a DER ``TimeStampResp`` over ``digest`` (SHA-256 of the stamped
    bytes). Returns {"gen_time", "serial", "tsa", "policy"}; raises
    TimestampError on any failure."""
    tag, resp, _, _ = _read(token_der)
    if tag != 0x30:
        raise TimestampError("not a TimeStampResp")
    parts = _children(resp)
    status_info = _children(_expect(parts[0], 0x30, "PKIStatusInfo"))
    status = int.from_bytes(_expect(status_info[0], 0x02, "status"), "big")
    if status not in (0, 1):
        raise TimestampError(f"TSA refused the request (status {status})")
    if len(parts) < 2:
        raise TimestampError("response carries no time-stamp token")

    content_info = _children(_expect(parts[1], 0x30, "ContentInfo"))
    if _oid(_expect(content_info[0], 0x06, "contentType")) != OID_SIGNED_DATA:
        raise TimestampError("time-stamp token is not CMS SignedData")
    signed_data = _children(_expect(_children(_expect(content_info[1], 0xA0, "content"))[0],
                                    0x30, "SignedData"))
    encap = certs_raw = signer_infos = None
    for item in signed_data[2:]:
        if item[0] == 0x30 and encap is None:
            encap = _children(item[1])
        elif item[0] == 0xA0:
            certs_raw = [c[2] for c in _children(item[1]) if c[0] == 0x30]
        elif item[0] == 0x31:
            signer_infos = _children(item[1])
    if encap is None or not signer_infos:
        raise TimestampError("SignedData lacks content or signer")
    if _oid(_expect(encap[0], 0x06, "eContentType")) != OID_TST_INFO:
        raise TimestampError("signed content is not a TSTInfo")
    tst_der = _expect(_children(_expect(encap[1], 0xA0, "eContent"))[0], 0x04, "eContent")

    # ---- TSTInfo: what was stamped, and when
    tst = _children(_expect((_read(tst_der)[0], _read(tst_der)[1], tst_der), 0x30, "TSTInfo"))
    policy = _oid(_expect(tst[1], 0x06, "policy"))
    imprint = _children(_expect(tst[2], 0x30, "messageImprint"))
    imprint_alg = _oid(_expect(_children(_expect(imprint[0], 0x30, "hashAlgorithm"))[0], 0x06, "oid"))
    if imprint_alg != OID_SHA256 or _expect(imprint[1], 0x04, "hashedMessage") != digest:
        raise TimestampError("time-stamp does not cover this checkpoint (imprint mismatch)")
    serial = int.from_bytes(_expect(tst[3], 0x02, "serialNumber"), "big")
    gen_time = _generalized_time(_expect(tst[4], 0x18, "genTime"))
    got_nonce = next((int.from_bytes(i[1], "big", signed=True) for i in tst[5:] if i[0] == 0x02),
                     None)
    if nonce is not None and got_nonce != nonce:
        raise TimestampError("time-stamp nonce mismatch (possible replay)")

    # ---- SignerInfo
    if len(signer_infos) != 1:
        raise TimestampError("exactly one signer is required")
    si = _children(_expect(signer_infos[0], 0x30, "SignerInfo"))
    sid = si[1]
    digest_oid = _oid(_expect(_children(_expect(si[2], 0x30, "digestAlgorithm"))[0], 0x06, "oid"))
    if si[3][0] != 0xA0:
        raise TimestampError("signed attributes are required")
    signed_attrs_raw = si[3][2]
    sig_oid = _oid(_expect(_children(_expect(si[4], 0x30, "signatureAlgorithm"))[0], 0x06, "oid"))
    signature = _expect(si[5], 0x04, "signature")

    attrs: dict[str, bytes] = {}
    for attr in _children(si[3][1]):
        fields = _children(_expect(attr, 0x30, "Attribute"))
        values = _children(_expect(fields[1], 0x31, "attribute values"))
        attrs[_oid(_expect(fields[0], 0x06, "attribute type"))] = values[0][2] if values else b""
    if digest_oid not in _HASHES:
        raise TimestampError(f"unsupported digest algorithm {digest_oid}")
    md = _read(attrs.get(OID_ATTR_MESSAGE_DIGEST, b"\x04\x00"))[1]
    if md != hashlib.new(_HASHES[digest_oid].name, tst_der).digest():
        raise TimestampError("messageDigest attribute does not match the TSTInfo")
    ct = attrs.get(OID_ATTR_CONTENT_TYPE)
    if ct is None or _oid(_read(ct)[1]) != OID_TST_INFO:
        raise TimestampError("contentType attribute is not TSTInfo")

    # ---- signer certificate
    cert = None
    candidates = [x509.load_der_x509_certificate(raw) for raw in (certs_raw or [])] + anchors
    if sid[0] == 0x30:  # issuerAndSerialNumber
        sid_fields = _children(sid[1])
        want_serial = int.from_bytes(_expect(sid_fields[1], 0x02, "serial"), "big", signed=True)
        cert = next((c for c in candidates if c.serial_number == want_serial
                     and c.issuer.public_bytes() == sid_fields[0][2]), None)
    elif sid[0] == 0x80:  # subjectKeyIdentifier
        for c in candidates:
            try:
                ski = c.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
            except x509.ExtensionNotFound:
                continue
            if ski == sid[1]:
                cert = c
                break
    if cert is None:
        raise TimestampError("signing certificate not found in token or trust bundle")
    # The signature covers the attributes re-tagged as a SET OF.
    _verify_signature(cert, sig_oid, digest_oid, signature, b"\x31" + signed_attrs_raw[1:])
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise TimestampError("signing certificate has no extended key usage") from exc
    if OID_EKU_TIMESTAMPING not in {u.dotted_string for u in eku}:
        raise TimestampError("signing certificate is not a time-stamping certificate")
    if not cert.not_valid_before_utc <= gen_time <= cert.not_valid_after_utc:
        raise TimestampError("signing certificate was not valid at genTime")
    if not _trusted(cert, anchors):
        raise TimestampError("time-stamp signer is not trusted (not in the pinned TSA bundle)")
    if crls:
        check_revocation(cert, gen_time, anchors, crls)
    return {"gen_time": gen_time.isoformat(), "serial": str(serial), "policy": policy,
            "tsa": cert.subject.rfc4514_string()}, cert


class TimestampAuthority:
    """Client for one TSA plus the pinned certificates that make it trusted."""

    def __init__(self, url: str | None, trusted_pem: bytes, *, client=None, timeout: float = 10.0,
                 crl_data: bytes | None = None, ocsp: bool = False,
                 ocsp_responder_url: str | None = None):
        self.url = url
        # With OCSP on, the signer's status is fetched when a token is made and
        # kept beside it, so the proof still verifies offline years later.
        self.ocsp = ocsp
        self.ocsp_responder_url = ocsp_responder_url
        self.require_ocsp = False   # verification refuses a token with no stored proof
        self.anchors = _load_trusted(trusted_pem)
        if not self.anchors:
            raise ValueError("TSA trust bundle contains no certificates")
        # Optional revocation lists, obtained by the operator (this code makes
        # no network call to fetch them) and checked on every verification.
        self.crls = load_crls(crl_data) if crl_data else []
        self._client = client
        self._timeout = timeout

    @classmethod
    def from_settings(cls, settings) -> TimestampAuthority | None:
        if not settings.tsa_cert_file:
            if settings.tsa_url:
                raise ValueError("ACP_TSA_URL requires ACP_TSA_CERT_FILE (pinned TSA certificates)")
            return None
        crl_data = None
        if getattr(settings, "tsa_crl_file", None):
            with open(settings.tsa_crl_file, "rb") as fh:
                crl_data = fh.read()
        with open(settings.tsa_cert_file, "rb") as fh:
            return cls(settings.tsa_url, fh.read(), crl_data=crl_data,
                       ocsp=bool(getattr(settings, "tsa_ocsp", False)),
                       ocsp_responder_url=getattr(settings, "tsa_ocsp_url", None) or None)

    def _fetch_ocsp(self, cert: x509.Certificate) -> bytes | None:
        """The responder's answer, or None if it could not be reached."""
        import httpx

        url = self.ocsp_responder_url or ocsp_url(cert)
        if not url:
            raise TimestampError("OCSP is enabled but the TSA certificate names no responder; "
                                 "set ACP_TSA_OCSP_URL")
        request = build_ocsp_request(cert, _issuer_of(cert, self.anchors))
        try:
            resp = (self._client or httpx).post(
                url, content=request, headers={"Content-Type": "application/ocsp-request"},
                timeout=self._timeout)
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            log.error("OCSP responder unreachable; time-stamp kept without a revocation "
                      "proof: %s", exc)
            return None
        return resp.content

    def stamp(self, message: bytes) -> dict[str, Any]:
        """Obtain and verify a token over ``message``. Returns
        {"token": base64 DER, "gen_time", "serial", "tsa", "policy"}."""
        import httpx

        if not self.url:
            raise TimestampError("no TSA URL configured")
        digest = hashlib.sha256(message).digest()
        nonce = int.from_bytes(os.urandom(8), "big") >> 1
        client = self._client or httpx
        resp = client.post(self.url, content=build_request(digest, nonce),
                           headers={"Content-Type": "application/timestamp-query"},
                           timeout=self._timeout)
        resp.raise_for_status()
        info, cert = _verify_token(resp.content, digest, self.anchors, nonce=nonce,
                                   crls=self.crls)
        out = {"token": base64.b64encode(resp.content).decode(), **info}
        if self.ocsp:
            proof = self._fetch_ocsp(cert)
            if proof is not None:
                # A responder that says "revoked" or "unknown" voids the token.
                out["ocsp_status"] = check_ocsp(cert, datetime.fromisoformat(info["gen_time"]),
                                                self.anchors, proof)
                out["ocsp"] = base64.b64encode(proof).decode()
        return out

    def verify(self, token_b64: str, message: bytes,
               ocsp_b64: str | None = None) -> dict[str, Any]:
        if self.require_ocsp and not ocsp_b64:
            raise TimestampError("no OCSP response was stored with this time-stamp")
        return verify_token(base64.b64decode(token_b64), hashlib.sha256(message).digest(),
                            self.anchors, crls=self.crls,
                            ocsp_response=base64.b64decode(ocsp_b64) if ocsp_b64 else None)
