"""A minimal SAML identity provider for tests: builds and signs responses."""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID
from lxml import etree

from acp.core.utils import utcnow
from acp.identity.saml import DS, EXC_C14N, NS, SAML, SAMLP

IDP = "https://idp.example.test/metadata"
SP = "https://acp.example.test/sp"
ACS = "https://acp.example.test/sso/saml/acs"


def _fmt(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Idp:
    def __init__(self, kind: str = "rsa"):
        self.key = (rsa.generate_private_key(public_exponent=65537, key_size=2048)
                    if kind == "rsa" else ec.generate_private_key(ec.SECP256R1()))
        self.kind = kind
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test idp")])
        now = utcnow()
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=30)).sign(self.key, hashes.SHA256()))
        self.cert_pem = cert.public_bytes(serialization.Encoding.PEM)

    def response_xml(self, *, name_id="alice@example.test", attributes=None, issuer=IDP,
                     audience=SP, recipient=ACS, now=None, lifetime=300,
                     in_response_to=None,
                     assertion_in_response_to=None) -> etree._Element:
        now = now or utcnow()
        attrs = attributes if attributes is not None else {"tenant": ["tenant-a"],
                                                            "roles": ["agent_operator"]}
        attr_xml = "".join(
            f'<saml:Attribute Name="{k}">'
            + "".join(f"<saml:AttributeValue>{v}</saml:AttributeValue>" for v in vs)
            + "</saml:Attribute>" for k, vs in attrs.items())
        irt = f' InResponseTo="{in_response_to}"' if in_response_to else ""
        confirmed = in_response_to if assertion_in_response_to is None else assertion_in_response_to
        scd_irt = f' InResponseTo="{confirmed}"' if confirmed else ""
        xml = f'''<samlp:Response xmlns:samlp="{SAMLP}" xmlns:saml="{SAML}" ID="_r{uuid.uuid4().hex}" Version="2.0" IssueInstant="{_fmt(now)}" Destination="{recipient}"{irt}><saml:Issuer>{issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a{uuid.uuid4().hex}" Version="2.0" IssueInstant="{_fmt(now)}"><saml:Issuer>{issuer}</saml:Issuer><saml:Subject><saml:NameID>{name_id}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="{_fmt(now + timedelta(seconds=lifetime))}" Recipient="{recipient}"{scd_irt}/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{_fmt(now - timedelta(seconds=5))}" NotOnOrAfter="{_fmt(now + timedelta(seconds=lifetime))}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{_fmt(now)}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>{attr_xml}</saml:AttributeStatement></saml:Assertion></samlp:Response>'''
        return etree.fromstring(xml.encode())

    def sign(self, element, key=None) -> None:
        """Add an enveloped signature to ``element`` (after its Issuer)."""
        key = key or self.key
        digest = base64.b64encode(hashlib.sha256(
            etree.tostring(element, method="c14n", exclusive=True, with_comments=False)).digest()).decode()
        alg = "rsa-sha256" if isinstance(key, rsa.RSAPrivateKey) else "ecdsa-sha256"
        sig = etree.fromstring(
            f'<ds:Signature xmlns:ds="{DS}"><ds:SignedInfo>'
            f'<ds:CanonicalizationMethod Algorithm="{EXC_C14N}"/>'
            f'<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#{alg}"/>'
            f'<ds:Reference URI="#{element.get("ID")}"><ds:Transforms>'
            '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
            f'<ds:Transform Algorithm="{EXC_C14N}"/></ds:Transforms>'
            '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
            f'<ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>'
            '<ds:SignatureValue/></ds:Signature>'.encode())
        element.insert(1, sig)
        info = etree.tostring(sig.find("ds:SignedInfo", NS), method="c14n", exclusive=True,
                              with_comments=False)
        if isinstance(key, rsa.RSAPrivateKey):
            raw = key.sign(info, padding.PKCS1v15(), hashes.SHA256())
        else:
            r, s = decode_dss_signature(key.sign(info, ec.ECDSA(hashes.SHA256())))
            raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        sig.find("ds:SignatureValue", NS).text = base64.b64encode(raw).decode()

    def make(self, *, sign="assertion", key=None, **kw) -> etree._Element:
        root = self.response_xml(**kw)
        if sign == "assertion":
            self.sign(root.find("saml:Assertion", NS), key)
        elif sign == "response":
            self.sign(root, key)
        return root


def encode(root) -> str:
    data = root if isinstance(root, bytes) else etree.tostring(root)
    return base64.b64encode(data).decode()
