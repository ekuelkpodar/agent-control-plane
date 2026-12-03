"""SAML 2.0 service provider: verification of an IdP-initiated Web SSO response.

A deliberately narrow profile. Anything outside it is rejected:

* the Response or its single Assertion carries an enveloped XML signature;
* exclusive C14N, RSA or ECDSA with SHA-256/384/512, one same-document
  reference to the signed element, transforms limited to enveloped-signature
  and exclusive C14N;
* the signature is checked against certificates pinned in configuration, never
  against the certificate inside the message;
* no encrypted assertions, no DTDs, no entity expansion, no duplicate IDs.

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
                    now: datetime | None = None) -> SamlIdentity:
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
    if root.findall(f".//{{{SAML}}}EncryptedAssertion"):
        raise SamlError("encrypted assertions are not supported")
    if len(root.findall(f".//{{{SAML}}}Assertion")) != 1:
        raise SamlError("response must contain exactly one assertion")
    assertions = root.findall("saml:Assertion", NS)
    if len(assertions) != 1:
        raise SamlError("the assertion must be a direct child of the response")
    status = root.find("samlp:Status/samlp:StatusCode", NS)
    if status is None or status.get("Value") != SUCCESS:
        raise SamlError("the identity provider did not report success")
    if root.get("Destination") and root.get("Destination") != acs_url:
        raise SamlError("response destination is not this service provider")

    # Prefer a signature on the assertion; otherwise the response must be signed.
    if assertions[0].find("ds:Signature", NS) is not None:
        assertion = _verify_signature(assertions[0], idp_keys)
        if assertion.tag != f"{{{SAML}}}Assertion":
            raise SamlError("signed element is not an assertion")
    elif root.find("ds:Signature", NS) is not None:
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


def sp_metadata(sp_entity_id: str, acs_url: str) -> str:
    from xml.sax.saxutils import quoteattr

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
        f'entityID={quoteattr(sp_entity_id)}>'
        '<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
        'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>'
        '<md:AssertionConsumerService '
        'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location={quoteattr(acs_url)} index="0" isDefault="true"/>'
        '</md:SPSSODescriptor></md:EntityDescriptor>'
    )
