"""SAML service provider, SCIM provisioning and their interaction."""

import copy
from datetime import timedelta
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient
from lxml import etree

from acp.core.utils import utcnow
from acp.identity import saml
from tests.conftest import API_KEY, bootstrap_headers
from tests.saml_idp import ACS, IDP, SP, Idp, encode

NS = saml.NS
PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


@pytest.fixture(scope="module")
def idp():
    return Idp()


def _verify(idp, root, **kw):
    args = dict(idp_keys=saml.load_certificates(idp.cert_pem), idp_entity_id=IDP,
                sp_entity_id=SP, acs_url=ACS)
    return saml.verify_response(encode(root), **{**args, **kw})


# ---------------------------------------------------------------- verifier

@pytest.mark.parametrize("sign", ["assertion", "response"])
def test_valid_response_is_accepted(idp, sign):
    ident = _verify(idp, idp.make(sign=sign))
    assert ident.name_id == "alice@example.test"
    assert ident.attributes == {"tenant": ["tenant-a"], "roles": ["agent_operator"]}


def test_ecdsa_signature_is_accepted():
    ec_idp = Idp("ec")
    assert _verify(ec_idp, ec_idp.make()).name_id == "alice@example.test"


def test_unsigned_and_wrongly_signed_are_rejected(idp):
    with pytest.raises(saml.SamlError, match="signed"):
        _verify(idp, idp.make(sign=None))
    with pytest.raises(saml.SamlError, match="does not verify"):
        _verify(idp, idp.make(key=Idp().key))


def test_tampering_after_signing_is_rejected(idp):
    root = idp.make()
    root.find(".//saml:NameID", NS).text = "mallory@example.test"
    with pytest.raises(saml.SamlError, match="digest mismatch"):
        _verify(idp, root)
    root = idp.make(sign="response")
    root.find(".//saml:AttributeValue", NS).text = "tenant-b"
    with pytest.raises(saml.SamlError, match="digest mismatch"):
        _verify(idp, root)


def test_signature_wrapping_is_rejected(idp):
    """A forged assertion is placed where the consumer reads, with the genuine
    signed assertion kept elsewhere in the document so its signature verifies."""
    genuine = idp.make()
    signed = genuine.find("saml:Assertion", NS)
    forged = copy.deepcopy(signed)
    forged.remove(forged.find("ds:Signature", NS))
    forged.set("ID", "_forged")
    forged.find(".//saml:NameID", NS).text = "admin@example.test"

    # 1. forged first, genuine as a sibling
    a = copy.deepcopy(genuine)
    a.insert(a.index(a.find("saml:Assertion", NS)), copy.deepcopy(forged))
    # 2. genuine hidden inside an extension element
    b = copy.deepcopy(genuine)
    ext = etree.SubElement(b, f"{{{saml.SAMLP}}}Extensions")
    ext.append(b.find("saml:Assertion", NS))
    b.append(copy.deepcopy(forged))
    # 3. forged assertion carrying the genuine one (and its signature) inside it
    c = copy.deepcopy(genuine)
    wrapper = copy.deepcopy(forged)
    wrapper.append(c.find("saml:Assertion", NS))
    c.append(wrapper)
    # 4. forged assertion with the genuine signature moved onto it
    d = copy.deepcopy(genuine)
    target = copy.deepcopy(forged)
    target.insert(1, copy.deepcopy(signed.find("ds:Signature", NS)))
    d.replace(d.find("saml:Assertion", NS), target)
    # 5. same ID as the signed assertion
    e = copy.deepcopy(genuine)
    twin = copy.deepcopy(forged)
    twin.set("ID", signed.get("ID"))
    e.insert(e.index(e.find("saml:Assertion", NS)), twin)

    for doc in (a, b, c, d, e):
        with pytest.raises(saml.SamlError):
            _verify(idp, doc)


def test_comments_cannot_truncate_the_name_id(idp):
    root = idp.response_xml(name_id="alice@example.test")
    name_id = root.find(".//saml:NameID", NS)
    name_id.text = "alice@example.test"
    comment = etree.Comment("x")
    comment.tail = ".attacker.test"
    name_id.append(comment)
    idp.sign(root.find("saml:Assertion", NS))
    # The whole signed value is read, never the part before the comment.
    assert _verify(idp, root).name_id == "alice@example.test.attacker.test"


@pytest.mark.parametrize("kw,match", [
    ({"audience": "https://other.example.test"}, "audience"),
    ({"recipient": "https://other.example.test/acs"}, "destination|confirmation"),
    ({"issuer": "https://rogue.example.test"}, "issuer"),
    ({"now": utcnow() - timedelta(hours=2)}, "expired"),
    ({"now": utcnow() + timedelta(hours=2)}, "not yet valid"),
    ({"in_response_to": "_req1", "assertion_in_response_to": ""}, "disagree"),
    ({"in_response_to": "_req1", "assertion_in_response_to": "_other"}, "disagree"),
])
def test_conditions_are_enforced(idp, kw, match):
    with pytest.raises(saml.SamlError, match=match):
        _verify(idp, idp.make(**kw))


def test_dtd_entities_and_encryption_are_rejected(idp):
    xml = etree.tostring(idp.make())
    doctype = b'<!DOCTYPE r [<!ENTITY x "y">]>' + xml
    with pytest.raises(saml.SamlError):
        _verify(idp, doctype)
    root = idp.make()
    etree.SubElement(root, f"{{{saml.SAML}}}EncryptedAssertion")
    with pytest.raises(saml.SamlError, match="encrypted"):
        _verify(idp, root)


def test_weak_algorithms_are_rejected(idp):
    root = idp.make()
    method = root.find(".//ds:SignatureMethod", NS)
    method.set("Algorithm", "http://www.w3.org/2000/09/xmldsig#rsa-sha1")
    with pytest.raises(saml.SamlError, match="unsupported signature"):
        _verify(idp, root)


# ---------------------------------------------------------------- endpoints

@pytest.fixture()
def sso(tmp_path, idp):
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    cert = tmp_path / "idp.pem"
    cert.write_bytes(idp.cert_pem)

    def build(**kw):
        cfg = Settings(database_url=f"sqlite:///{tmp_path / 't.db'}", api_key=API_KEY,
                       saml_idp_entity_id=IDP, saml_idp_cert_file=str(cert),
                       saml_sp_entity_id=SP, saml_acs_url=ACS, **kw)
        reset_db_cache()
        return TestClient(create_app(cfg), raise_server_exceptions=False)

    return build


def _login(client, root):
    return client.post("/sso/saml/acs", content=urlencode({"SAMLResponse": encode(root)}),
                       headers={"Content-Type": "application/x-www-form-urlencoded"})


def test_saml_login_issues_a_short_lived_credential_once(sso, idp):
    client = sso()
    root = idp.make()
    r = _login(client, root)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["principal"] == "alice@example.test" and body["role"] == "agent_operator"
    assert r.headers["cache-control"] == "no-store"
    h = {"Authorization": f"Bearer {body['api_key']}"}
    assert client.get("/api/v1/agents", headers=h).status_code == 200
    assert client.post("/api/v1/api-keys", headers=h,
                       json={"principal": "x", "role": "viewer"}).status_code == 403

    assert _login(client, root).status_code == 401  # replay
    assert _login(client, idp.make(sign=None)).status_code == 401
    assert "does not verify" not in _login(client, idp.make(key=Idp().key)).text

    log = client.get("/api/v1/audit", headers=bootstrap_headers()).text
    assert "SsoLogin" in log
    md = client.get("/sso/saml/metadata")
    assert md.status_code == 200 and ACS in md.text


def test_saml_cannot_grant_the_provisioner_role_or_unknown_roles(sso, idp):
    client = sso()
    for roles in (["identity_provisioner"], ["nonsense"], []):
        r = _login(client, idp.make(attributes={"tenant": ["tenant-a"], "roles": roles}))
        assert r.status_code == 403, roles


def _start_login(client):
    """Follow GET /sso/saml/login as a browser would; returns (request id, cookie header)."""
    import zlib
    from base64 import b64decode
    from urllib.parse import parse_qs, urlsplit

    resp = client.get("/sso/saml/login?RelayState=dash", follow_redirects=False)
    assert resp.status_code == 302
    target = urlsplit(resp.headers["location"])
    assert f"{target.scheme}://{target.netloc}{target.path}" == "https://idp.example.test/sso"
    query = parse_qs(target.query)
    assert query["RelayState"] == ["dash"]
    xml = zlib.decompress(b64decode(query["SAMLRequest"][0]), -15)
    request = etree.fromstring(xml)
    assert request.get("AssertionConsumerServiceURL") == ACS
    assert request.findtext("{urn:oasis:names:tc:SAML:2.0:assertion}Issuer") == SP
    cookie = resp.headers["set-cookie"]
    for flag in ("HttpOnly", "Secure", "SameSite=none", "Path=/sso/saml"):
        assert flag.lower() in cookie.lower()
    request_id = request.get("ID")
    assert f"acp_saml_req={request_id}" in cookie
    return request_id, {"Cookie": f"acp_saml_req={request_id}"}


def _answer(client, root, headers=None):
    return client.post("/sso/saml/acs", content=urlencode({"SAMLResponse": encode(root)}),
                       headers={"Content-Type": "application/x-www-form-urlencoded",
                                **(headers or {})})


def test_sp_initiated_login_binds_the_answer_to_the_request_and_the_browser(sso, idp):
    client = sso(saml_idp_sso_url="https://idp.example.test/sso", saml_allow_unsolicited=False)
    with client:
        # An unsolicited response is refused in this mode.
        assert _answer(client, idp.make()).status_code == 401
        # A response naming a request this service never issued is refused.
        assert _answer(client, idp.make(in_response_to="_forged"),
                       {"Cookie": "acp_saml_req=_forged"}).status_code == 401

        # The right request, delivered through a different browser (login CSRF).
        request_id, cookie = _start_login(client)
        assert _answer(client, idp.make(in_response_to=request_id)).status_code == 401
        # ...and that attempt consumed the request: it cannot be answered later.
        assert _answer(client, idp.make(in_response_to=request_id), cookie).status_code == 401

        request_id, cookie = _start_login(client)
        ok = _answer(client, idp.make(in_response_to=request_id), cookie)
        assert ok.status_code == 200, ok.text
        assert ok.json()["principal"] == "alice@example.test"
        # A second answer to the same request is refused (single use).
        assert _answer(client, idp.make(in_response_to=request_id), cookie).status_code == 401


def test_sp_initiated_request_expires(sso, idp, monkeypatch):
    client = sso(saml_idp_sso_url="https://idp.example.test/sso", saml_request_ttl_seconds=60)
    with client:
        request_id, cookie = _start_login(client)
        import acp.api.routers.sso as sso_router

        real = sso_router.utcnow
        monkeypatch.setattr(sso_router, "utcnow", lambda: real() + timedelta(seconds=120))
        assert _answer(client, idp.make(in_response_to=request_id, now=real() + timedelta(seconds=120)),
                       cookie).status_code == 401


def test_sp_initiated_login_needs_the_idp_url(sso):
    with sso() as client:
        assert client.get("/sso/saml/login", follow_redirects=False).status_code == 404


def test_saml_not_configured_is_404(tmp_path):
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    reset_db_cache()
    c = TestClient(create_app(Settings(database_url=f"sqlite:///{tmp_path / 't.db'}",
                                       api_key=API_KEY)))
    assert c.post("/sso/saml/acs", content="SAMLResponse=x").status_code == 404


def _provisioner(client, tenant="tenant-a"):
    r = client.post("/api/v1/api-keys", headers=bootstrap_headers(tenant),
                    json={"principal": "okta", "role": "identity_provisioner"})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['api_key']}"}


def test_scim_user_and_group_lifecycle(sso):
    client = sso()
    p = _provisioner(client)
    r = client.post("/scim/v2/Users", headers=p, json={
        "schemas": [saml and "urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "alice@example.test", "externalId": "00u1",
        "name": {"formatted": "Alice A"}, "emails": [{"value": "alice@example.test"}]})
    assert r.status_code == 201, r.text
    assert r.headers["content-type"].startswith("application/scim+json")
    uid = r.json()["id"]
    assert r.json()["displayName"] == "Alice A" and r.json()["active"] is True
    assert client.post("/scim/v2/Users", headers=p,
                       json={"userName": "alice@example.test"}).status_code == 409

    found = client.get('/scim/v2/Users?filter=userName eq "alice@example.test"', headers=p).json()
    assert found["totalResults"] == 1 and found["Resources"][0]["id"] == uid
    assert client.get('/scim/v2/Users?filter=userName eq "nobody"',
                      headers=p).json()["totalResults"] == 0
    bad = client.get("/scim/v2/Users?filter=userName co \"a\"", headers=p)
    assert bad.status_code == 400 and bad.json()["scimType"] == "invalidFilter"

    g = client.post("/scim/v2/Groups", headers=p, json={
        "displayName": "ACP Approvers", "members": [{"value": uid}]})
    assert g.status_code == 201, g.text
    gid = g.json()["id"]
    r = client.patch(f"/scim/v2/Groups/{gid}", headers=p, json={"schemas": [PATCH], "Operations": [
        {"op": "remove", "path": f'members[value eq "{uid}"]'}]})
    assert r.status_code == 200 and r.json()["members"] == []
    r = client.patch(f"/scim/v2/Groups/{gid}", headers=p, json={"schemas": [PATCH], "Operations": [
        {"op": "add", "path": "members", "value": [{"value": uid}]}]})
    assert r.json()["members"] == [{"value": uid}]
    assert client.patch(f"/scim/v2/Groups/{gid}", headers=p, json={"schemas": [PATCH], "Operations": [
        {"op": "add", "path": "members", "value": [{"value": "ghost"}]}]}).status_code == 400

    r = client.patch(f"/scim/v2/Users/{uid}", headers=p, json={"schemas": [PATCH], "Operations": [
        {"op": "Replace", "value": {"active": False}}]})
    assert r.status_code == 200 and r.json()["active"] is False
    assert client.delete(f"/scim/v2/Users/{uid}", headers=p).status_code == 204
    assert client.get(f"/scim/v2/Users/{uid}", headers=p).status_code == 404
    assert client.get(f"/scim/v2/Groups/{gid}", headers=p).json()["members"] == []
    assert client.delete(f"/scim/v2/Groups/{gid}", headers=p).status_code == 204


def test_scim_is_for_the_provisioner_only_and_tenant_scoped(sso):
    client = sso()
    p = _provisioner(client)
    viewer = client.post("/api/v1/api-keys", headers=bootstrap_headers(),
                         json={"principal": "v", "role": "viewer"}).json()["api_key"]
    assert client.get("/scim/v2/Users",
                      headers={"Authorization": f"Bearer {viewer}"}).status_code == 403
    # the provisioner can do nothing else
    assert client.get("/api/v1/agents", headers=p).status_code == 403
    assert client.get("/scim/v2/Users").status_code == 401
    uid = client.post("/scim/v2/Users", headers=p, json={"userName": "a"}).json()["id"]
    other = _provisioner(client, "tenant-b")
    assert client.get(f"/scim/v2/Users/{uid}", headers=other).status_code == 404
    assert client.get("/scim/v2/Users", headers=other).json()["totalResults"] == 0
    # an operator cannot mint a provisioner credential
    op = client.post("/api/v1/api-keys", headers=bootstrap_headers(),
                     json={"principal": "o", "role": "agent_operator"}).json()["api_key"]
    assert client.post("/api/v1/api-keys", headers={"Authorization": f"Bearer {op}"},
                       json={"principal": "x", "role": "identity_provisioner"}
                       ).status_code == 403


def test_scim_enforcement_and_deprovisioning_end_sso_access(sso, idp):
    client = sso(scim_enforced=True, scim_group_role_map="ACP Approvers=approver")
    p = _provisioner(client)
    # not provisioned: a valid assertion is still refused
    assert _login(client, idp.make()).status_code == 403

    uid = client.post("/scim/v2/Users", headers=p,
                      json={"userName": "alice@example.test"}).json()["id"]
    # role from SCIM group membership when the assertion carries none
    client.post("/scim/v2/Groups", headers=p,
                json={"displayName": "ACP Approvers", "members": [{"value": uid}]})
    r = _login(client, idp.make(attributes={"tenant": ["tenant-a"]}))
    assert r.status_code == 200 and r.json()["role"] == "approver", r.text
    h = {"Authorization": f"Bearer {r.json()['api_key']}"}
    assert client.get("/api/v1/approvals", headers=h).status_code == 200

    # deactivation in the IdP revokes the session here at once
    r = client.patch(f"/scim/v2/Users/{uid}", headers=p, json={"schemas": [PATCH], "Operations": [
        {"op": "replace", "path": "active", "value": False}]})
    assert r.status_code == 200
    assert client.get("/api/v1/approvals", headers=h).status_code == 401
    assert _login(client, idp.make(attributes={"tenant": ["tenant-a"]})).status_code == 403
    log = client.get("/api/v1/audit", headers=bootstrap_headers()).text
    assert "ScimUserDeactivated" in log
