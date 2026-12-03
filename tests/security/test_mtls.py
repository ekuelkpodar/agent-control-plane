"""Mutual TLS on the API listener, exercised over a real socket."""

import socket
import threading
import time
from datetime import timedelta

import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from acp.core.utils import utcnow


def _cert(cn, issuer_key=None, issuer_name=None, ca=False, san=None):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = utcnow()
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer_name or name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if san:
        import ipaddress

        b = b.add_extension(x509.SubjectAlternativeName(
            [x509.IPAddress(ipaddress.ip_address(san))]), critical=False)
    signer = issuer_key or key
    b = (b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()),
                        critical=False))
    if ca:
        b = b.add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
            key_encipherment=False, data_encipherment=False, key_agreement=False,
            encipher_only=False, decipher_only=False), critical=True)
    cert = b.sign(signer, hashes.SHA256())
    return key, cert, name


def _write(path, key=None, cert=None):
    if key is not None:
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    else:
        path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(path)


@pytest.fixture()
def mtls_server(tmp_path):
    from acp.api.app import create_app, tls_options
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    ca_key, ca_cert, ca_name = _cert("test ca", ca=True)
    s_key, s_cert, _ = _cert("acp-api", ca_key, ca_name, san="127.0.0.1")
    c_key, c_cert, _ = _cert("acp-worker", ca_key, ca_name)
    rogue_key, rogue_cert, _ = _cert("rogue", ca=True)
    files = {
        "ca": _write(tmp_path / "ca.pem", cert=ca_cert),
        "cert": _write(tmp_path / "s.pem", cert=s_cert), "key": _write(tmp_path / "s.key", s_key),
        "ccert": _write(tmp_path / "c.pem", cert=c_cert), "ckey": _write(tmp_path / "c.key", c_key),
        "rcert": _write(tmp_path / "r.pem", cert=rogue_cert),
        "rkey": _write(tmp_path / "r.key", rogue_key),
    }
    cfg = Settings(database_url=f"sqlite:///{tmp_path / 't.db'}", api_key="k" * 30,
                   tls_cert_file=files["cert"], tls_key_file=files["key"],
                   tls_client_ca_file=files["ca"], tls_require_client_cert=True)
    reset_db_cache()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(create_app(cfg), host="127.0.0.1", port=port,
                                           log_level="error", **tls_options(cfg)))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started
    yield f"https://127.0.0.1:{port}", files
    server.should_exit = True
    thread.join(timeout=5)


def test_listener_requires_a_client_certificate_from_the_trusted_ca(mtls_server):
    url, f = mtls_server
    import ssl

    def ctx(cert=None, key=None):
        c = ssl.create_default_context(cafile=f["ca"])
        if cert:
            c.load_cert_chain(cert, key)
        return c

    with httpx.Client(verify=ctx(f["ccert"], f["ckey"])) as ok:
        assert ok.get(f"{url}/health").status_code == 200
    for bad in (ctx(), ctx(f["rcert"], f["rkey"])):
        with httpx.Client(verify=bad) as client, pytest.raises(httpx.TransportError):
            client.get(f"{url}/health")
    # and the server certificate is verified by the client
    with httpx.Client(verify=ssl.create_default_context()) as client, \
            pytest.raises(httpx.TransportError):
        client.get(f"{url}/health")


def test_tls_options_validation():
    from acp.api.app import tls_options
    from acp.core.config import Settings

    assert tls_options(Settings()) == {}
    with pytest.raises(RuntimeError):
        tls_options(Settings(tls_require_client_cert=True))
    with pytest.raises(RuntimeError):
        tls_options(Settings(tls_cert_file="a", tls_key_file="b", tls_require_client_cert=True))
