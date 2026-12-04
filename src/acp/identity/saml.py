"""SAML 2.0 service provider: verification of an IdP-initiated Web SSO response.

A deliberately narrow profile. Anything outside it is rejected:

* the Response or its single Assertion carries an enveloped XML signature;
* exclusive C14N, RSA or ECDSA with SHA-256/384/512, one same-document
  reference to the signed element, transforms limited to enveloped-signature
  and exclusive C14N;
* the signature is checked against certificates pinned in configuration, never
  against the certificate inside the message;
* encrypted assertions only as AES-GCM under RSA-OAEP, and still signed;
* no DTDs, no entity expansion, no duplicate IDs.

After the signature verifies, every value is read from a document re-parsed
from the exact bytes that were digested, so content placed outside the signed
element (signature wrapping) or hidden by comments cannot influence the result.

Issuer, audience, recipient, validity window and one-time use (replay cache)
are then enforced. A solicited response reports the AuthnRequest it answers
(``in_response_to``, read from the signed assertion); the caller checks that
the request was issued here, is unused and belongs to this browser.

lxml provides parsing and canonicalisation; ``cryptography`` verifies.
This code has been tested against its own signer and hostile variants of those
messages, not against a commercial IdP, and should be reviewed independently
before it is relied on.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from acp.core.utils import utcnow

SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
DS = "http://www.w3.org/2000/09/xmldsig#"
EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
NS = {"samlp": SAMLP, "saml": SAML, "ds": DS, "ec": EXC_C14N}

_HASHES = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
DIGESTS = {
    "http://www.w3.org/2001/04/xmlenc#sha256": "sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384": "sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512": "sha512",
}
SIGNATURES = {
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": ("rsa", "sha256"),
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384": ("rsa", "sha384"),
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": ("rsa", "sha512"),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": ("ecdsa", "sha256"),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": ("ecdsa", "sha384"),
    "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": ("ecdsa", "sha512"),
}
MAX_BYTES = 256 * 1024
XENC = "http://www.w3.org/2001/04/xmlenc#"
XENC11 = "http://www.w3.org/2009/xmlenc11#"
NS.update({"xenc": XENC, "xenc11": XENC11})
# Authenticated content encryption only. CBC is refused: without integrity it
# can be altered and used as a decryption oracle.
CONTENT_CIPHERS = {f"{XENC11}aes128-gcm": 16, f"{XENC11}aes192-gcm": 24, f"{XENC11}aes256-gcm": 32}
OAEP_MGF1P = f"{XENC}rsa-oaep-mgf1p"     # MGF1 with SHA-1, digest SHA-1 unless stated
OAEP_11 = f"{XENC11}rsa-oaep"            # MGF stated explicitly
OAEP_DIGESTS = {"http://www.w3.org/2000/09/xmldsig#sha1": hashes.SHA1,
                f"{XENC}sha256": hashes.SHA256, f"{XENC}sha512": hashes.SHA512,
                "http://www.w3.org/2001/04/xmldsig-more#sha384": hashes.SHA384}
OAEP_MGFS = {f"{XENC11}mgf1sha1": hashes.SHA1, f"{XENC11}mgf1sha256": hashes.SHA256,
             f"{XENC11}mgf1sha384": hashes.SHA384, f"{XENC11}mgf1sha512": hashes.SHA512}


class SamlError(Exception):
    pass


@dataclass
class SamlIdentity:
    assertion_id: str
    name_id: str
    issuer: str
    attributes: dict[str, list[str]] = field(default_factory=dict)
    not_on_or_after: datetime | None = None
    session_not_on_or_after: datetime | None = None
    # The AuthnRequest this answers (from the signed subject confirmation), or "".
    in_response_to: str = ""


def _etree():
    try:
        from lxml import etree
    except ImportError as exc:  # pragma: no cover - depends on the install
        raise SamlError("SAML needs lxml, which is not installed") from exc
    return etree


def parse(xml: bytes):
    etree = _etree()
    if len(xml) > MAX_BYTES:
        raise SamlError("response too large")
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False,
                             dtd_validation=False, remove_comments=True, remove_pis=True,
                             huge_tree=False)
    try:
        root = etree.fromstring(xml, parser)
    except etree.XMLSyntaxError as exc:
        raise SamlError("response is not well-formed XML") from exc
    tree = root.getroottree()
    if tree.docinfo.doctype or tree.docinfo.internalDTD is not None:
        raise SamlError("document type declarations are not accepted")
    return root


def load_certificates(pem: bytes) -> list:
    """Public keys of the pinned IdP signing certificates still within validity."""
    now = utcnow()
    keys = []
    for cert in x509.load_pem_x509_certificates(pem):
        not_before = cert.not_valid_before_utc.replace(tzinfo=None)
        not_after = cert.not_valid_after_utc.replace(tzinfo=None)
        if not_before <= now <= not_after:
            keys.append(cert.public_key())
    if not keys:
        raise SamlError("no pinned IdP certificate is currently valid")
    return keys


def _one(parent, path: str, what: str):
    found = parent.findall(path, NS)
    if len(found) != 1:
        raise SamlError(f"expected exactly one {what}, found {len(found)}")
    return found[0]


def _prefixes(method_el) -> list[str]:
    inc = method_el.find("ec:InclusiveNamespaces", NS)
    return (inc.get("PrefixList") or "").split() if inc is not None else []


def _c14n(el, prefixes: list[str]) -> bytes:
    return _etree().tostring(el, method="c14n", exclusive=True, with_comments=False,
                             inclusive_ns_prefixes=prefixes or None)


def _without_signature(el):
    """A copy of ``el`` with its enveloped signature removed and the text that
    followed the signature kept in place."""
    clone = copy.deepcopy(el)
    sigs = clone.findall("ds:Signature", NS)
    if len(sigs) != 1:
        raise SamlError("signed element must contain exactly one signature")
    sig = sigs[0]
    tail = sig.tail or ""
    prev = sig.getprevious()
    if prev is not None:
        prev.tail = (prev.tail or "") + tail
    else:
        clone.text = (clone.text or "") + tail
    sig.tail = None
    clone.remove(sig)
    return clone


def _verify_signature(signed_el, keys: list):
    """Verify the enveloped signature on ``signed_el``. Returns a document
    parsed from the digested bytes: the only content that is trusted."""
    sig = _one(signed_el, "ds:Signature", "signature")
    info = _one(sig, "ds:SignedInfo", "SignedInfo")
    c14n_method = _one(info, "ds:CanonicalizationMethod", "CanonicalizationMethod")
    if c14n_method.get("Algorithm") != EXC_C14N:
        raise SamlError("unsupported canonicalisation method")
    sig_alg = SIGNATURES.get(_one(info, "ds:SignatureMethod", "SignatureMethod").get("Algorithm"))
    if sig_alg is None:
        raise SamlError("unsupported signature algorithm")
    ref = _one(info, "ds:Reference", "Reference")
    element_id = signed_el.get("ID")
    if not element_id or ref.get("URI") != f"#{element_id}":
        raise SamlError("signature does not reference the element that contains it")

    ref_prefixes: list[str] = []
    transforms = ref.findall("ds:Transforms/ds:Transform", NS)
    algorithms = [t.get("Algorithm") for t in transforms]
    if ENVELOPED not in algorithms or any(a not in (ENVELOPED, EXC_C14N) for a in algorithms):
        raise SamlError("unsupported reference transforms")
    if len(algorithms) != len(set(algorithms)):
        raise SamlError("repeated reference transform")
    for t in transforms:
        if t.get("Algorithm") == EXC_C14N:
            ref_prefixes = _prefixes(t)
    digest_name = DIGESTS.get(_one(ref, "ds:DigestMethod", "DigestMethod").get("Algorithm"))
    if digest_name is None:
        raise SamlError("unsupported digest algorithm")

    signed_bytes = _c14n(_without_signature(signed_el), ref_prefixes)
    try:
        claimed = base64.b64decode(_one(ref, "ds:DigestValue", "DigestValue").text or "",
                                   validate=False)
        signature = base64.b64decode(_one(sig, "ds:SignatureValue", "SignatureValue").text or "",
                                     validate=False)
    except ValueError as exc:
        raise SamlError("malformed signature encoding") from exc
    if not hmac.compare_digest(hashlib.new(digest_name, signed_bytes).digest(), claimed):
        raise SamlError("digest mismatch: signed content was altered")

    signed_info = _c14n(info, _prefixes(c14n_method))
    kind, hash_name = sig_alg
    algorithm = _HASHES[hash_name]()
    for key in keys:
        try:
            if kind == "rsa" and isinstance(key, rsa.RSAPublicKey):
                if key.key_size < 2048:
                    continue
                key.verify(signature, signed_info, padding.PKCS1v15(), algorithm)
            elif kind == "ecdsa" and isinstance(key, ec.EllipticCurvePublicKey):
                half = len(signature) // 2
                der = encode_dss_signature(int.from_bytes(signature[:half], "big"),
                                           int.from_bytes(signature[half:], "big"))
                key.verify(der, signed_info, ec.ECDSA(algorithm))
            else:
                continue
            return parse(signed_bytes)
        except InvalidSignature:
            continue
    raise SamlError("signature does not verify against a pinned IdP certificate")


def load_private_key(pem: bytes):
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise SamlError("the service provider key must be RSA, 2048 bits or more")
    return key


def decrypt_assertion(encrypted_el, sp_key) -> bytes:
    """The plaintext of a ``saml:EncryptedAssertion`` (XML Encryption):
    an AES-GCM content key transported with RSA-OAEP to this service provider."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    data = _one(encrypted_el, "xenc:EncryptedData", "EncryptedData")
    key_len = CONTENT_CIPHERS.get(_one(data, "xenc:EncryptionMethod",
                                       "EncryptionMethod").get("Algorithm"))
    if key_len is None:
        raise SamlError("unsupported content encryption (AES-GCM is required)")
    wrapped = data.findall("ds:KeyInfo/xenc:EncryptedKey", NS) \
        or encrypted_el.findall("xenc:EncryptedKey", NS)
    if len(wrapped) != 1:
        raise SamlError("expected exactly one EncryptedKey")
    method = _one(wrapped[0], "xenc:EncryptionMethod", "key EncryptionMethod")
    algorithm = method.get("Algorithm")
    digest_el = method.find("ds:DigestMethod", NS)
    digest = OAEP_DIGESTS.get(digest_el.get("Algorithm")) if digest_el is not None \
        else hashes.SHA1
    if algorithm == OAEP_MGF1P:
        mgf = hashes.SHA1
    elif algorithm == OAEP_11:
        mgf_el = method.find("xenc11:MGF", NS)
        mgf = OAEP_MGFS.get(mgf_el.get("Algorithm")) if mgf_el is not None else hashes.SHA1
    else:
        raise SamlError("unsupported key transport (RSA-OAEP is required)")
    if digest is None or mgf is None:
        raise SamlError("unsupported RSA-OAEP parameters")
    try:
        key_ct = base64.b64decode(_text(_one(wrapped[0], "xenc:CipherData/xenc:CipherValue",
                                             "key CipherValue")), validate=False)
        body = base64.b64decode(_text(_one(data, "xenc:CipherData/xenc:CipherValue",
                                           "CipherValue")), validate=False)
        # One failure message for every cause, so the endpoint is not an oracle.
        content_key = sp_key.decrypt(key_ct, padding.OAEP(
            mgf=padding.MGF1(mgf()), algorithm=digest(), label=None))  # noqa: S303
        if len(content_key) != key_len or len(body) < 12 + 16:
            raise ValueError("bad lengths")
        return AESGCM(content_key).decrypt(body[:12], body[12:], None)
    except SamlError:
        raise
    except Exception:
        raise SamlError("the encrypted assertion could not be decrypted") from None


def sign_element(element, key) -> None:
    """Add an enveloped RSA-SHA256 signature to ``element`` (after its Issuer)."""
    etree = _etree()
    digest = base64.b64encode(hashlib.sha256(_c14n(element, [])).digest()).decode()
    sig = etree.fromstring(
        f'<ds:Signature xmlns:ds="{DS}"><ds:SignedInfo>'
        f'<ds:CanonicalizationMethod Algorithm="{EXC_C14N}"/>'
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
        f'<ds:Reference URI="#{element.get("ID")}"><ds:Transforms>'
        f'<ds:Transform Algorithm="{ENVELOPED}"/><ds:Transform Algorithm="{EXC_C14N}"/>'
        '</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
        f'<ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>'
        '<ds:SignatureValue/></ds:Signature>'.encode())
    element.insert(1, sig)
    info = _c14n(sig.find("ds:SignedInfo", NS), [])
    sig.find("ds:SignatureValue", NS).text = base64.b64encode(
        key.sign(info, padding.PKCS1v15(), hashes.SHA256())).decode()


@dataclass
class LogoutRequest:
    request_id: str
    name_id: str
    session_indexes: list[str] = field(default_factory=list)


def verify_logout_request(saml_request_b64: str, *, idp_keys: list, idp_entity_id: str,
                          slo_url: str, clock_skew_seconds: int = 60,
                          now: datetime | None = None) -> LogoutRequest:
    """Verify a signed LogoutRequest (HTTP-POST binding) from the identity provider."""
    try:
        root = parse(base64.b64decode(saml_request_b64, validate=False))
    except ValueError as exc:
        raise SamlError("SAMLRequest is not base64") from exc
    if root.tag != f"{{{SAMLP}}}LogoutRequest":
        raise SamlError("not a SAML LogoutRequest")
    ids = root.xpath("//@ID")
    if len(ids) != len(set(ids)):
        raise SamlError("duplicate ID attributes")
    if root.find("ds:Signature", NS) is None:
        raise SamlError("the logout request is not signed")
    trusted = _verify_signature(root, idp_keys)
    if _text(trusted.find("saml:Issuer", NS)) != idp_entity_id:
        raise SamlError("logout request issuer is not the configured identity provider")
    if trusted.get("Destination") != slo_url:
        raise SamlError("logout request destination is not this service provider")
    now = now or utcnow()
    skew = timedelta(seconds=clock_skew_seconds)
    issued = _time(trusted.get("IssueInstant"))
    expires = _time(trusted.get("NotOnOrAfter")) or (issued + timedelta(minutes=5) if issued
                                                     else None)
    if issued is None or issued - skew > now or now - skew >= expires:
        raise SamlError("logout request is not current")
    if trusted.find("saml:EncryptedID", NS) is not None:
        raise SamlError("encrypted name identifiers are not supported")
    name_id = _text(trusted.find("saml:NameID", NS))
    if not name_id or not trusted.get("ID"):
        raise SamlError("logout request names no subject")
    return LogoutRequest(request_id=trusted.get("ID"), name_id=name_id,
                         session_indexes=[_text(e) for e in
                                          trusted.findall("samlp:SessionIndex", NS)])


def logout_response(sp_entity_id: str, destination: str, in_response_to: str,
                    sp_key=None, now: datetime | None = None) -> bytes:
    """A LogoutResponse reporting success, signed when the SP has a key."""
    import secrets
    from xml.sax.saxutils import escape, quoteattr

    issued = (now or utcnow()).strftime("%Y-%m-%dT%H:%M:%SZ")
    xml = (f'<samlp:LogoutResponse xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}" '
           f'ID="_{secrets.token_hex(20)}" Version="2.0" IssueInstant="{issued}" '
           f'Destination={quoteattr(destination)} InResponseTo={quoteattr(in_response_to)}>'
           f'<saml:Issuer>{escape(sp_entity_id)}</saml:Issuer>'
           f'<samlp:Status><samlp:StatusCode Value="{SUCCESS}"/></samlp:Status>'
           '</samlp:LogoutResponse>')
    root = _etree().fromstring(xml.encode())
    if sp_key is not None:
        sign_element(root, sp_key)
    return _etree().tostring(root)


def logout_request_url(idp_slo_url: str, sp_entity_id: str, name_id: str, sp_key=None,
                       now: datetime | None = None) -> str:
    """SP-initiated logout, HTTP-Redirect binding. With an SP key the query is
    signed (the binding's detached signature); most IdPs require that."""
    import secrets
    import zlib
    from urllib.parse import urlencode
    from xml.sax.saxutils import escape, quoteattr

    issued = (now or utcnow()).strftime("%Y-%m-%dT%H:%M:%SZ")
    xml = (f'<samlp:LogoutRequest xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}" '
           f'ID="_{secrets.token_hex(20)}" Version="2.0" IssueInstant="{issued}" '
           f'Destination={quoteattr(idp_slo_url)}>'
           f'<saml:Issuer>{escape(sp_entity_id)}</saml:Issuer>'
           f'<saml:NameID>{escape(name_id)}</saml:NameID></samlp:LogoutRequest>')
    deflater = zlib.compressobj(9, zlib.DEFLATED, -15)
    packed = deflater.compress(xml.encode()) + deflater.flush()
    query = urlencode({"SAMLRequest": base64.b64encode(packed).decode()})
    if sp_key is not None:
        query += "&" + urlencode(
            {"SigAlg": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"})
        signature = sp_key.sign(query.encode(), padding.PKCS1v15(), hashes.SHA256())
        query += "&" + urlencode({"Signature": base64.b64encode(signature).decode()})
    return idp_slo_url + ("&" if "?" in idp_slo_url else "?") + query


def _time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SamlError("malformed timestamp") from exc
    if parsed.tzinfo is not None:
        parsed = (parsed - parsed.utcoffset()).replace(tzinfo=None)
    return parsed


def _text(el) -> str:
    return (el.text or "").strip() if el is not None else ""


def verify_response(saml_response_b64: str, *, idp_keys: list, idp_entity_id: str,
                    sp_entity_id: str, acs_url: str, clock_skew_seconds: int = 60,
                    now: datetime | None = None, sp_key=None) -> SamlIdentity:
    """Verify a base64 SAMLResponse (HTTP-POST binding) and return who it asserts."""
    if not (idp_entity_id and sp_entity_id and acs_url):
        raise SamlError("SAML is not configured")
    try:
        xml = base64.b64decode(saml_response_b64, validate=False)
    except ValueError as exc:
        raise SamlError("SAMLResponse is not base64") from exc
    root = parse(xml)
    if root.tag != f"{{{SAMLP}}}Response":
        raise SamlError("not a SAML Response")
    ids = root.xpath("//@ID")
    if len(ids) != len(set(ids)):
        raise SamlError("duplicate ID attributes")
    status = root.find("samlp:Status/samlp:StatusCode", NS)
    if status is None or status.get("Value") != SUCCESS:
        raise SamlError("the identity provider did not report success")
    if root.get("Destination") and root.get("Destination") != acs_url:
        raise SamlError("response destination is not this service provider")

    encrypted = root.findall(f".//{{{SAML}}}EncryptedAssertion")
    plain = root.findall(f".//{{{SAML}}}Assertion")
    if len(encrypted) + len(plain) != 1:
        raise SamlError("response must contain exactly one assertion")
    if (encrypted or plain)[0].getparent() is not root:
        raise SamlError("the assertion must be a direct child of the response")
    response_signed = root.find("ds:Signature", NS) is not None

    if encrypted:
        if sp_key is None:
            raise SamlError("encrypted assertions are not supported "
                            "(no service provider key is configured)")
        # A signature over the response covers the ciphertext: check it first
        # and decrypt only what it covered.
        source = _verify_signature(root, idp_keys) if response_signed else root
        decrypted = parse(decrypt_assertion(
            _one(source, "saml:EncryptedAssertion", "EncryptedAssertion"), sp_key))
        if decrypted.tag != f"{{{SAML}}}Assertion":
            raise SamlError("the decrypted content is not an assertion")
        ids = decrypted.xpath("//@ID")
        if len(ids) != len(set(ids)):
            raise SamlError("duplicate ID attributes")
        if decrypted.find("ds:Signature", NS) is not None:
            assertion = _verify_signature(decrypted, idp_keys)
            if assertion.tag != f"{{{SAML}}}Assertion":
                raise SamlError("signed element is not an assertion")
        elif response_signed:
            assertion = decrypted
        else:
            raise SamlError("neither the response nor the assertion is signed")
    # Prefer a signature on the assertion; otherwise the response must be signed.
    elif plain[0].find("ds:Signature", NS) is not None:
        assertion = _verify_signature(plain[0], idp_keys)
        if assertion.tag != f"{{{SAML}}}Assertion":
            raise SamlError("signed element is not an assertion")
    elif response_signed:
        trusted = _verify_signature(root, idp_keys)
        assertion = _one(trusted, "saml:Assertion", "assertion")
    else:
        raise SamlError("neither the response nor the assertion is signed")

    now = now or utcnow()
    skew = timedelta(seconds=clock_skew_seconds)
    if _text(assertion.find("saml:Issuer", NS)) != idp_entity_id:
        raise SamlError("assertion issuer is not the configured identity provider")

    conditions = _one(assertion, "saml:Conditions", "Conditions")
    not_before = _time(conditions.get("NotBefore"))
    not_on_or_after = _time(conditions.get("NotOnOrAfter"))
    if not_on_or_after is None:
        raise SamlError("assertion has no expiry")
    if not_before is not None and now + skew < not_before:
        raise SamlError("assertion is not yet valid")
    if now - skew >= not_on_or_after:
        raise SamlError("assertion has expired")
    audiences = [_text(a) for a in
                 conditions.findall("saml:AudienceRestriction/saml:Audience", NS)]
    if sp_entity_id not in audiences:
        raise SamlError("assertion audience is not this service provider")

    subject = _one(assertion, "saml:Subject", "Subject")
    name_id = _text(subject.find("saml:NameID", NS))
    if not name_id:
        raise SamlError("assertion has no NameID")
    confirmed = False
    in_response_to = ""
    for conf in subject.findall("saml:SubjectConfirmation", NS):
        data = conf.find("saml:SubjectConfirmationData", NS)
        if conf.get("Method") != BEARER or data is None:
            continue
        if data.get("Recipient") != acs_url:
            continue
        expires = _time(data.get("NotOnOrAfter"))
        if expires is None or now - skew >= expires:
            continue
        confirmed = True
        in_response_to = data.get("InResponseTo") or ""
        break
    if not confirmed:
        raise SamlError("no valid bearer subject confirmation for this service provider")
    # The response element may be unsigned, so its InResponseTo is only a hint:
    # the value that counts is the one inside the signed assertion, and the two
    # must not disagree. The caller decides whether that request was ours.
    if (root.get("InResponseTo") or "") != in_response_to:
        raise SamlError("InResponseTo of the response and of the assertion disagree")

    attributes: dict[str, list[str]] = {}
    for attr in assertion.findall("saml:AttributeStatement/saml:Attribute", NS):
        values = [_text(v) for v in attr.findall("saml:AttributeValue", NS)]
        attributes.setdefault(attr.get("Name") or "", []).extend(v for v in values if v)
    authn = assertion.find("saml:AuthnStatement", NS)
    assertion_id = assertion.get("ID") or ""
    if not assertion_id:
        raise SamlError("assertion has no ID")
    return SamlIdentity(
        assertion_id=assertion_id, name_id=name_id, issuer=idp_entity_id,
        attributes=attributes, not_on_or_after=not_on_or_after,
        session_not_on_or_after=_time(authn.get("SessionNotOnOrAfter")) if authn is not None
        else None, in_response_to=in_response_to)


def authn_request(sp_entity_id: str, acs_url: str, destination: str,
                  now: datetime | None = None) -> tuple[str, bytes]:
    """An AuthnRequest for the HTTP-Redirect binding. Returns (request id, XML)."""
    import secrets
    from xml.sax.saxutils import escape, quoteattr

    request_id = "_" + secrets.token_hex(20)
    issued = (now or utcnow()).strftime("%Y-%m-%dT%H:%M:%SZ")
    xml = (
        f'<samlp:AuthnRequest xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}" '
        f'ID="{request_id}" Version="2.0" IssueInstant="{issued}" '
        f'Destination={quoteattr(destination)} '
        'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'AssertionConsumerServiceURL={quoteattr(acs_url)}>'
        f'<saml:Issuer>{escape(sp_entity_id)}</saml:Issuer>'
        '</samlp:AuthnRequest>')
    return request_id, xml.encode()


def redirect_url(idp_sso_url: str, request_xml: bytes, relay_state: str = "") -> str:
    """HTTP-Redirect binding: raw DEFLATE, base64, URL-encoded."""
    import zlib
    from urllib.parse import urlencode

    deflater = zlib.compressobj(9, zlib.DEFLATED, -15)
    packed = deflater.compress(request_xml) + deflater.flush()
    params = {"SAMLRequest": base64.b64encode(packed).decode()}
    if relay_state:
        params["RelayState"] = relay_state
    return idp_sso_url + ("&" if "?" in idp_sso_url else "?") + urlencode(params)


def sp_metadata(sp_entity_id: str, acs_url: str, *, slo_url: str = "",
                sp_cert_pem: bytes | None = None) -> str:
    from xml.sax.saxutils import quoteattr

    key_descriptors = slo = ""
    if sp_cert_pem:
        cert = x509.load_pem_x509_certificate(sp_cert_pem)
        from cryptography.hazmat.primitives.serialization import Encoding

        b64 = base64.b64encode(cert.public_bytes(Encoding.DER)).decode()
        key_info = (f'<ds:KeyInfo xmlns:ds="{DS}"><ds:X509Data><ds:X509Certificate>{b64}'
                    '</ds:X509Certificate></ds:X509Data></ds:KeyInfo>')
        key_descriptors = (f'<md:KeyDescriptor use="signing">{key_info}</md:KeyDescriptor>'
                           f'<md:KeyDescriptor use="encryption">{key_info}</md:KeyDescriptor>')
    if slo_url:
        slo = ('<md:SingleLogoutService '
               'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
               f'Location={quoteattr(slo_url)}/>')

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
        f'entityID={quoteattr(sp_entity_id)}>'
        '<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
        'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        f'{key_descriptors}{slo}'
        '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>'
        '<md:AssertionConsumerService '
        'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location={quoteattr(acs_url)} index="0" isDefault="true"/>'
        '</md:SPSSODescriptor></md:EntityDescriptor>'
    )
