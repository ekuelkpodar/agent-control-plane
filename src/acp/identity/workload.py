"""Workload identity from the client certificate (SPIFFE X.509-SVID).

The TLS layer has already verified the certificate against
``ACP_TLS_CLIENT_CA_FILE`` by the time anything here runs. This module only
carries the verified certificate to the application and reads the workload's
identity from it.

uvicorn does not hand the peer certificate to the ASGI application, so the
listener uses a protocol class that wraps the app per connection and adds the
certificate to the request scope.
"""

from __future__ import annotations

import json

SCOPE_KEY = "acp.tls.client_cert_der"


def with_peer_certificate(base):
    """A uvicorn HTTP protocol class that puts the verified client
    certificate (DER) in ``scope["extensions"]``."""

    class PeerCertificateProtocol(base):
        def connection_made(self, transport):
            super().connection_made(transport)
            ssl_object = transport.get_extra_info("ssl_object")
            der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
            if not der:
                return
            inner = self.app

            async def app(scope, receive, send):
                if scope["type"] in ("http", "websocket"):
                    scope["extensions"] = {**(scope.get("extensions") or {}), SCOPE_KEY: der}
                await inner(scope, receive, send)

            self.app = app

    return PeerCertificateProtocol


def http_protocol():
    """The protocol class uvicorn would pick, with the certificate hook."""
    try:
        from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol as Base
    except ImportError:  # httptools is optional
        from uvicorn.protocols.http.h11_impl import H11Protocol as Base
    return with_peer_certificate(Base)


class WorkloadIdentityError(Exception):
    pass


def spiffe_id(cert_der: bytes) -> str:
    """The SPIFFE ID of an X.509-SVID: its single URI subject alternative name."""
    from cryptography import x509

    cert = x509.load_der_x509_certificate(cert_der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise WorkloadIdentityError("client certificate has no subject alternative name") from exc
    uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    # The SVID specification allows exactly one URI SAN; more is ambiguous.
    if len(uris) != 1 or not uris[0].startswith("spiffe://"):
        raise WorkloadIdentityError("client certificate is not an X.509-SVID "
                                    "(it must carry exactly one spiffe:// URI)")
    return uris[0]


def parse_workload_map(raw: str) -> dict[str, dict]:
    """``ACP_SPIFFE_ID_MAP``: SPIFFE ID (or a prefix ending in ``/*``) to
    ``{"tenant": ..., "role": ...}``."""
    from acp.governance.permissions import ROLE_RANK

    raw = (raw or "").strip()
    if not raw:
        return {}
    try:
        table = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"ACP_SPIFFE_ID_MAP is not valid JSON: {exc}") from exc
    for pattern, grant in table.items():
        fixed = pattern[:-2] if pattern.endswith("/*") else pattern
        if not pattern.startswith("spiffe://") or "*" in fixed:
            raise ValueError(f"ACP_SPIFFE_ID_MAP: {pattern!r} must be a spiffe:// ID, "
                             "optionally ending in /*")
        if not isinstance(grant, dict) or not grant.get("tenant") \
                or grant.get("role") not in ROLE_RANK:
            raise ValueError(f"ACP_SPIFFE_ID_MAP: {pattern!r} needs a tenant and a known role")
        if grant["role"] == "platform_admin":
            raise ValueError("ACP_SPIFFE_ID_MAP cannot grant platform_admin to a workload")
    return table


def resolve_workload(cert_der: bytes, trust_domain: str, table: dict[str, dict]) -> tuple[str, dict]:
    """(SPIFFE ID, grant) for a verified client certificate, or raise."""
    identity = spiffe_id(cert_der)
    if not trust_domain or not identity.startswith(f"spiffe://{trust_domain}/"):
        raise WorkloadIdentityError(f"workload {identity!r} is not in the configured trust domain")
    grant = table.get(identity)
    if grant is None:
        # Longest matching prefix wins, so a narrower rule overrides a broader one.
        prefixes = [p for p in table if p.endswith("/*") and identity.startswith(p[:-1])]
        grant = table[max(prefixes, key=len)] if prefixes else None
    if grant is None:
        raise WorkloadIdentityError(f"workload {identity!r} is not registered")
    return identity, grant
