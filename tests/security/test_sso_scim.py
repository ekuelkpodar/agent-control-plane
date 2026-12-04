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
from tests.saml_idp import ACS, IDP, SP, Idp, encode, encrypt_assertion, logout_request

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
    with pytest.raises(saml.SamlError, match="exactly one assertion"):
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
    assert client.get('/scim/v2/Users?filter=userName co "ALICE"',
                      headers=p).json()["totalResults"] == 1
    bad = client.get("/scim/v2/Users?filter=userName zz \"a\"", headers=p)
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


def test_scim_filter_expressions():
    from acp.identity import scim_filter as f

    alice = {"userName": "Alice@Example.test", "active": True, "externalId": "e-1",
             "name": {"formatted": "Alice A"},
             "emails": [{"value": "alice@example.test", "type": "work", "primary": True},
                        {"value": "al@home.test", "type": "home"}],
             "meta": {"lastModified": "2026-03-01T10:00:00Z"}}
    bob = {"userName": "bob", "active": False, "emails": [], "meta": {
        "lastModified": "2026-01-01T10:00:00Z"}}

    def hit(expr, who=alice):
        return f.matches(f.parse(expr), who)

    assert hit('userName eq "alice@example.test"')            # case-insensitive
    assert hit('USERNAME sw "ali" and active eq true')
    assert not hit('userName sw "ali" and active eq false')
    assert hit('userName eq "x" or name.formatted co "ice"')
    assert hit('not (userName eq "bob")') and not hit('not (active eq true)')
    assert hit('emails.value ew "@home.test"') and not hit('emails.value ew "@home.test"', bob)
    # a value filter needs one element to satisfy both conditions
    assert hit('emails[type eq "work" and value co "example"]')
    assert not hit('emails[type eq "home" and value co "example"]')
    assert hit('emails[type eq "home"] and externalId pr')
    assert not hit("externalId pr", bob) and not hit("emails pr", bob)
    assert hit('userName ne "bob"') and hit('emails.value ne "x"', bob)
    assert hit('meta.lastModified gt "2026-02-01T00:00:00Z"')
    assert not hit('meta.lastModified gt "2026-02-01T00:00:00Z"', bob)
    assert hit('urn:ietf:params:scim:schemas:core:2.0:User:userName sw "alice"')
    # and binds tighter than or
    assert hit('userName eq "nobody" and active eq true or externalId eq "e-1"')
    assert hit('userName eq "a\\"b"', {"userName": 'a"b'})

    for bad in ("", "userName", 'userName eq', 'userName eq "a" and', '(userName eq "a"',
                'userName eq "a")', 'userName like "a"', 'not userName eq "a"', "eq eq eq",
                'emails[type eq "work"', "(" * 30 + 'a eq "b"' + ")" * 30, 'a eq "b" ' * 400):
        with pytest.raises(f.FilterError):
            f.parse(bad)


def test_scim_complex_filters_and_bulk_through_the_api(sso):
    with sso() as client:
        p = _provisioner(client)
        bulk = {"schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"], "Operations": [
            {"method": "POST", "path": "/Users", "bulkId": "u1",
             "data": {"userName": "ann@example.test", "displayName": "Ann",
                      "emails": [{"value": "ann@example.test", "type": "work"}]}},
            {"method": "POST", "path": "/Users", "bulkId": "u2",
             "data": {"userName": "ben@example.test", "active": False}},
            {"method": "POST", "path": "/Users", "bulkId": "dup",
             "data": {"userName": "ann@example.test"}},
            {"method": "POST", "path": "/Groups", "bulkId": "g1",
             "data": {"displayName": "operators",
                      "members": [{"value": "bulkId:u1"}, {"value": "bulkId:u2"}]}},
            {"method": "PATCH", "path": "/Users/bulkId:u2", "data": {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "replace", "path": "active", "value": True}]}},
            {"method": "POST", "path": "/Groups", "bulkId": "g2",
             "data": {"displayName": "broken", "members": [{"value": "bulkId:nope"}]}},
            {"method": "DELETE", "path": "/Users/does-not-exist"},
            {"method": "GET", "path": "/Users"},
        ]}
        r = client.post("/scim/v2/Bulk", headers=p, json=bulk)
        assert r.status_code == 200, r.text
        ops = r.json()["Operations"]
        assert [o["status"] for o in ops] == ["201", "201", "409", "201", "200", "409", "404", "400"]
        assert ops[2]["response"]["scimType"] == "uniqueness" and "location" not in ops[2]
        uid = ops[0]["location"].rsplit("/", 1)[1]

        users = client.get("/scim/v2/Users", headers=p).json()
        assert users["totalResults"] == 2, "a failed operation left a resource behind"
        assert all(u["active"] for u in users["Resources"])
        group = client.get('/scim/v2/Groups?filter=displayName eq "operators"',
                           headers=p).json()["Resources"][0]
        assert len(group["members"]) == 2 and {"value": uid} in group["members"]

        def count(expr, kind="Users"):
            return client.get(f"/scim/v2/{kind}", params={"filter": expr},
                              headers=p).json()["totalResults"]

        assert count('userName sw "ann" or userName sw "ben"') == 2
        assert count('emails[type eq "work" and value ew "example.test"]') == 1
        assert count('displayName pr and not (userName co "ben")') == 1
        assert count(f'members.value eq "{uid}"', "Groups") == 1
        assert count('members[value eq "nobody"]', "Groups") == 0

        # failOnErrors stops the request; the bulk endpoint is the provisioner's only
        stopped = client.post("/scim/v2/Bulk", headers=p, json={**bulk, "failOnErrors": 1,
                              "Operations": bulk["Operations"][2:5]})
        assert [o["status"] for o in stopped.json()["Operations"]] == ["409"]
        admin = client.post("/api/v1/api-keys", headers=bootstrap_headers(),
                            json={"principal": "adm", "role": "tenant_admin"}).json()["api_key"]
        assert client.post("/scim/v2/Bulk", headers={"Authorization": f"Bearer {admin}"},
                           json=bulk).status_code == 403
        assert client.post("/scim/v2/Bulk", headers=p, json={"Operations": []}).status_code == 400


# ------------------------------------------------------ encrypted assertions
@pytest.fixture(scope="module")
def sp_key():
    from cryptography.hazmat.primitives.asymmetric import rsa

    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.mark.parametrize("opts", [
    {}, {"oaep": "sha256"}, {"content": "aes128-gcm", "key_inside": False}])
def test_encrypted_assertion_is_decrypted_then_held_to_the_same_checks(idp, sp_key, opts):
    # signed assertion inside the ciphertext
    root = encrypt_assertion(idp.make(sign="assertion"), sp_key.public_key(), **opts)
    assert _verify(idp, root, sp_key=sp_key).name_id == "alice@example.test"
    # unsigned assertion, response signed over the ciphertext
    root = encrypt_assertion(idp.make(sign=None), sp_key.public_key(), **opts)
    idp.sign(root)
    assert _verify(idp, root, sp_key=sp_key).name_id == "alice@example.test"
    # conditions still apply to what was decrypted
    root = encrypt_assertion(idp.make(audience="https://other.example"), sp_key.public_key(),
                             **opts)
    with pytest.raises(saml.SamlError, match="audience"):
        _verify(idp, root, sp_key=sp_key)


def test_encryption_does_not_replace_the_signature(idp, sp_key):
    """Anyone can encrypt to the SP's public key; only the IdP can sign."""
    root = encrypt_assertion(idp.make(sign=None, name_id="root@example.test"),
                             sp_key.public_key())
    with pytest.raises(saml.SamlError, match="neither"):
        _verify(idp, root, sp_key=sp_key)
    forged = Idp()
    root = encrypt_assertion(forged.make(sign="assertion"), sp_key.public_key())
    with pytest.raises(saml.SamlError, match="pinned"):
        _verify(idp, root, sp_key=sp_key)


def test_weak_or_broken_encryption_is_refused(idp, sp_key):
    from cryptography.hazmat.primitives.asymmetric import rsa

    pub = sp_key.public_key()
    with pytest.raises(saml.SamlError, match="no service provider key"):
        _verify(idp, encrypt_assertion(idp.make(), pub))
    with pytest.raises(saml.SamlError, match="AES-GCM"):
        _verify(idp, encrypt_assertion(idp.make(), pub, content="cbc"), sp_key=sp_key)
    with pytest.raises(saml.SamlError, match="RSA-OAEP"):
        _verify(idp, encrypt_assertion(idp.make(), pub, oaep="v15"), sp_key=sp_key)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(saml.SamlError, match="could not be decrypted"):
        _verify(idp, encrypt_assertion(idp.make(), pub), sp_key=other)
    # a flipped ciphertext bit fails authentication instead of yielding altered XML
    root = encrypt_assertion(idp.make(), pub)
    value = root.findall(f".//{{{saml.XENC}}}CipherValue")[-1]
    raw = bytearray(__import__("base64").b64decode(value.text))
    raw[40] ^= 1
    value.text = __import__("base64").b64encode(bytes(raw)).decode()
    with pytest.raises(saml.SamlError, match="could not be decrypted"):
        _verify(idp, root, sp_key=sp_key)
    # two assertions (one encrypted, one plain) is still refused
    root = encrypt_assertion(idp.make(), pub)
    root.append(idp.make().find(f"{{{saml.SAML}}}Assertion"))
    with pytest.raises(saml.SamlError, match="exactly one"):
        _verify(idp, root, sp_key=sp_key)


# ------------------------------------------------------------- single logout
@pytest.fixture()
def slo(sso, sp_key, tmp_path):
    from datetime import timedelta as td

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "acp sp")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(sp_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(utcnow() - td(days=1)).not_valid_after(utcnow() + td(days=30))
            .sign(sp_key, hashes.SHA256()))
    key_file, cert_file = tmp_path / "sp.key", tmp_path / "sp.crt"
    key_file.write_bytes(sp_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return lambda **kw: sso(saml_sp_key_file=str(key_file), saml_sp_cert_file=str(cert_file), **kw)


SLO = ACS[:-len("/acs")] + "/slo"


def _slo(client, root):
    return client.post("/sso/saml/slo", content=urlencode({"SAMLRequest": encode(root),
                                                           "RelayState": "r<1>"}),
                       headers={"Content-Type": "application/x-www-form-urlencoded"})


def test_encrypted_login_and_metadata_through_the_api(slo, idp, sp_key):
    with slo() as client:
        r = _login(client, encrypt_assertion(idp.make(), sp_key.public_key()))
        assert r.status_code == 200 and r.json()["principal"] == "alice@example.test"
        meta = client.get("/sso/saml/metadata").text
        assert 'use="encryption"' in meta and "SingleLogoutService" in meta and SLO in meta


def test_idp_logout_request_ends_every_session_of_that_user(slo, idp, sp_key):
    with slo(saml_idp_slo_url="https://idp.example.test/slo") as client:
        alice1 = _login(client, idp.make()).json()["api_key"]
        alice2 = _login(client, idp.make()).json()["api_key"]
        bob = _login(client, idp.make(name_id="bob@example.test")).json()["api_key"]

        def alive(key):
            return client.get("/api/v1/whoami",
                              headers={"Authorization": f"Bearer {key}"}).status_code == 200

        assert alive(alice1) and alive(alice2) and alive(bob)

        # unsigned, signed by someone else, wrong destination, stale: all refused
        forged = Idp()
        for bad in (logout_request(idp, destination=SLO, sign=False),
                    logout_request(forged, destination=SLO),
                    logout_request(idp, destination="https://other.example/slo"),
                    logout_request(idp, destination=SLO, now=utcnow() - timedelta(hours=1)),
                    logout_request(idp, destination=SLO, issuer="https://evil.example")):
            assert _slo(client, bad).status_code == 401
        assert alive(alice1) and alive(alice2)

        request = logout_request(idp, destination=SLO)
        r = _slo(client, request)
        assert r.status_code == 200 and "text/html" in r.headers["content-type"]
        assert not alive(alice1) and not alive(alice2) and alive(bob)
        assert _slo(client, request).status_code == 401  # replay

        # the answer posted back to the IdP is a signed, successful LogoutResponse
        import re
        from base64 import b64decode

        assert 'action="https://idp.example.test/slo"' in r.text and "r&lt;1&gt;" in r.text
        answer = etree.fromstring(b64decode(re.search(
            r'name="SAMLResponse" value="([^"]+)"', r.text).group(1)))
        assert answer.get("InResponseTo") == request.get("ID")
        assert "status:Success" in etree.tostring(answer).decode()
        trusted = saml._verify_signature(answer, [sp_key.public_key()])
        assert trusted.tag.endswith("LogoutResponse")

        events = client.get("/api/v1/audit?limit=50", headers=bootstrap_headers()).json()["items"]
        logout_events = [e for e in events if e["event_type"] == "SsoLogout"]
        assert len(logout_events) == 1


def test_user_logout_ends_only_that_session(slo, idp, sp_key):
    from base64 import b64decode
    from urllib.parse import parse_qs, urlsplit

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    with slo(saml_idp_slo_url="https://idp.example.test/slo") as client:
        one = {"Authorization": "Bearer " + _login(client, idp.make()).json()["api_key"]}
        two = {"Authorization": "Bearer " + _login(client, idp.make()).json()["api_key"]}
        r = client.post("/sso/saml/logout", headers=one)
        assert r.status_code == 200 and r.json()["logged_out"] is True
        assert client.get("/api/v1/whoami", headers=one).status_code == 401
        assert client.get("/api/v1/whoami", headers=two).status_code == 200

        # the redirect to the IdP carries a signed LogoutRequest
        url = urlsplit(r.json()["idp_logout_url"])
        signed, _, signature = url.query.rpartition("&Signature=")
        sp_key.public_key().verify(b64decode(parse_qs("Signature=" + signature)["Signature"][0]),
                                   signed.encode(), padding.PKCS1v15(), hashes.SHA256())
        assert "SigAlg=" in signed and signed.startswith("SAMLRequest=")

        # an ordinary API key is not a SAML session
        assert client.post("/sso/saml/logout", headers=bootstrap_headers()).status_code == 400
        assert client.post("/sso/saml/logout").status_code == 401
