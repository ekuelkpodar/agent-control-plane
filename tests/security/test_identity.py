"""Security: identity comes from the credential, never from headers; RBAC on every route."""

import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from tests.conftest import API_KEY, bootstrap_headers, mk_agent, mk_tool


def test_forged_role_and_principal_headers_are_ignored(app_client, H):
    """The original finding: X-Role: platform_admin granted platform_admin."""
    client, _ = app_client
    h = {**H(role="viewer"), "X-Role": "platform_admin", "X-Principal": "cfo@bank.example"}
    me = client.get("/api/v1/whoami", headers=h).json()
    assert me["role"] == "viewer" and me["principal"] == "viewer@tenant-a"
    r = client.post("/api/v1/tools", headers=h, json={"name": "x", "risk_class": "critical"})
    assert r.status_code == 403


def test_api_key_cannot_switch_tenant_with_header(app_client, H):
    """The original finding: changing X-Tenant-ID read another tenant's audit log."""
    client, _ = app_client
    mk_tool(client, H("tenant-b"), "tenant-b-tool")
    h = {**H("tenant-a", role="auditor"), "X-Tenant-ID": "tenant-b"}
    assert client.get("/api/v1/whoami", headers=h).json()["tenant_id"] == "tenant-a"
    assert client.get("/api/v1/tools", headers=h).json()["items"] == []
    events = client.get("/api/v1/audit", headers=h).json()["items"]
    assert all(e["tenant_id"] == "tenant-a" for e in events)


@pytest.mark.parametrize("role,method,path,body", [
    ("viewer", "post", "/api/v1/tools", {"name": "t"}),
    ("viewer", "post", "/api/v1/agents", {"name": "a"}),
    ("viewer", "post", "/api/v1/tasks", {"goal": "g"}),
    ("viewer", "get", "/api/v1/audit", None),
    ("viewer", "post", "/api/v1/budgets", {"scope": "tenant", "scope_id": "x", "limit": 1}),
    ("agent_operator", "post", "/api/v1/tools", {"name": "t"}),
    ("agent_operator", "put", "/api/v1/policies", {"content": {}}),
    ("agent_operator", "post", "/api/v1/api-keys", {"principal": "p", "role": "viewer"}),
    ("approver", "post", "/api/v1/tasks", {"goal": "g"}),
    ("auditor", "post", "/api/v1/agents", {"name": "a"}),
    ("auditor", "delete", "/api/v1/audit/1/payload?reason=x", None),
    ("tenant_admin", "get", "/api/v1/admin/posture", None),
])
def test_rbac_denies(app_client, H, role, method, path, body):
    client, _ = app_client
    r = client.request(method, path, headers=H(role=role), json=body)
    assert r.status_code == 403, r.text


def test_rbac_denial_is_audited(app_client, H):
    client, _ = app_client
    client.post("/api/v1/tools", headers=H(role="viewer"), json={"name": "t"})
    items = client.get("/api/v1/audit?event_type=PermissionDenied", headers=H()).json()["items"]
    assert items and items[0]["action"] == "tools.create"
    assert items[0]["actor"]["principal"] == "viewer@tenant-a"


def test_every_api_route_declares_a_permission(app_client):
    """A new route without a require(...) guard fails the build."""
    _, app = app_client
    public = {"/api/v1/health"}
    unguarded = []
    for route in app.routes:
        if not isinstance(route, APIRoute) or not route.path.startswith(("/api/v1", "/scim/")):
            continue
        if route.path in public:
            continue
        calls = [d.call for d in route.dependant.dependencies]
        if not any(getattr(c, "acp_permission", None) for c in calls):
            unguarded.append(f"{sorted(route.methods)} {route.path}")
    assert unguarded == []


def test_revoked_and_expired_keys_rejected(app_client, H):
    client, app = app_client
    r = client.post("/api/v1/api-keys", headers=H(), json={"principal": "svc", "role": "viewer"})
    key, key_id = r.json()["api_key"], r.json()["id"]
    hk = {"Authorization": f"Bearer {key}"}
    assert client.get("/api/v1/agents", headers=hk).status_code == 200
    assert client.delete(f"/api/v1/api-keys/{key_id}", headers=H()).status_code == 200
    assert client.get("/api/v1/agents", headers=hk).status_code == 401

    from datetime import timedelta

    from acp.core.utils import utcnow
    from acp.db.models import ApiKey
    r = client.post("/api/v1/api-keys", headers=H(), json={"principal": "svc2", "role": "viewer"})
    with app.state.container.session() as s:
        s.get(ApiKey, r.json()["id"]).expires_at = utcnow() - timedelta(seconds=1)
        s.commit()
    assert client.get("/api/v1/agents",
                      headers={"Authorization": f"Bearer {r.json()['api_key']}"}).status_code == 401


def test_only_secret_hash_is_stored(app_client, H):
    client, app = app_client
    from acp.db.models import ApiKey
    r = client.post("/api/v1/api-keys", headers=H(), json={"principal": "svc", "role": "viewer"})
    secret = r.json()["api_key"].split("_", 2)[2]
    with app.state.container.session() as s:
        row = s.get(ApiKey, r.json()["id"])
        assert secret not in (row.secret_hash, row.description) and len(row.secret_hash) == 64
    listed = client.get("/api/v1/api-keys", headers=H()).json()["items"]
    assert all("api_key" not in k and "secret_hash" not in k for k in listed)


def test_cannot_mint_stronger_or_cross_tenant_credentials(app_client, H):
    client, _ = app_client
    r = client.post("/api/v1/api-keys", headers=H(), json={"principal": "p", "role": "platform_admin"})
    assert r.status_code == 403
    r = client.post("/api/v1/api-keys", headers=H(),
                    json={"principal": "p", "role": "viewer", "tenant_id": "tenant-b"})
    assert r.status_code == 403


def test_bootstrap_key_can_be_disabled(tmp_path):
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    reset_db_cache()
    app = create_app(Settings(database_url=f"sqlite:///{tmp_path}/t.db", api_key=API_KEY,
                              bootstrap_key_enabled=False))
    with TestClient(app) as client:
        assert client.get("/api/v1/agents", headers=bootstrap_headers()).status_code == 401


def test_failed_logins_are_throttled(tmp_path):
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    reset_db_cache()
    app = create_app(Settings(database_url=f"sqlite:///{tmp_path}/t.db", api_key=API_KEY,
                              auth_max_failures_per_minute=3))
    with TestClient(app) as client:
        bad = {"Authorization": "Bearer nope", "X-Tenant-ID": "t"}
        assert [client.get("/api/v1/agents", headers=bad).status_code for _ in range(4)] == \
            [401, 401, 401, 429]
        # Even a valid credential waits out the window from that address.
        assert client.get("/api/v1/agents", headers=bootstrap_headers()).status_code == 429


# ---------------------------------------------------------------- OIDC

@pytest.fixture()
def oidc(tmp_path):
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update({"kid": "idp-1", "use": "sig", "alg": "RS256"})
    reset_db_cache()
    app = create_app(Settings(
        database_url=f"sqlite:///{tmp_path}/t.db", api_key=API_KEY,
        oidc_issuer="https://idp.example", oidc_audience="acp",
        oidc_jwks_json=json.dumps({"keys": [jwk]}),
        oidc_role_map="grp-agent-approvers=approver,grp-acp-admins=tenant_admin"))

    def token(signing_key=key, **overrides):
        claims = {"iss": "https://idp.example", "aud": "acp", "sub": "jane@bank.example",
                  "tenant": "bank", "roles": ["grp-agent-approvers"],
                  "exp": int(time.time()) + 300, **overrides}
        return jwt.encode(claims, signing_key, algorithm="RS256", headers={"kid": "idp-1"})

    with TestClient(app) as client:
        yield client, token


def _bearer(t):
    return {"Authorization": f"Bearer {t}"}


def test_oidc_token_sets_identity_from_claims(oidc):
    client, token = oidc
    me = client.get("/api/v1/whoami", headers=_bearer(token())).json()
    assert me == {**me, "tenant_id": "bank", "principal": "jane@bank.example",
                  "role": "approver", "auth_method": "oidc"}
    # Strongest mapped role wins; unmapped groups are ignored.
    t = token(roles=["grp-agent-approvers", "grp-acp-admins", "everyone"])
    assert client.get("/api/v1/whoami", headers=_bearer(t)).json()["role"] == "tenant_admin"


@pytest.mark.parametrize("overrides,status", [
    ({"exp": int(time.time()) - 10}, 401),
    ({"iss": "https://evil.example"}, 401),
    ({"aud": "another-app"}, 401),
    ({"roles": ["everyone"]}, 403),
    ({"tenant": None}, 403),
])
def test_oidc_rejects_bad_tokens(oidc, overrides, status):
    client, token = oidc
    assert client.get("/api/v1/whoami", headers=_bearer(token(**overrides))).status_code == status


def test_oidc_rejects_token_signed_by_another_key(oidc):
    client, token = oidc
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert client.get("/api/v1/whoami", headers=_bearer(token(signing_key=other))).status_code == 401


def test_agent_validation_requires_a_second_person(app_client, H):
    client, _ = app_client
    tool = mk_tool(client, H(), "mock_echo")
    agent = mk_agent(client, H(role="agent_operator"), "a", [tool["id"]], activate=False)
    assert agent["governance"]["validation_status"] == "pending"
    # Operators cannot validate at all; the creator cannot validate their own agent.
    path = f"/api/v1/agents/{agent['id']}/validate"
    assert client.post(path, headers=H(role="agent_operator"), json={}).status_code == 403
    own = mk_agent(client, H(), "b", [tool["id"]], activate=False)
    assert client.post(f"/api/v1/agents/{own['id']}/validate", headers=H(), json={}).status_code == 403
    r = client.post(path, headers=H(), json={"note": "reviewed evals"})
    assert r.status_code == 200
    gov = r.json()["governance"]
    assert gov["validation_status"] == "validated" and gov["validated_by"] == "tenant_admin@tenant-a"
