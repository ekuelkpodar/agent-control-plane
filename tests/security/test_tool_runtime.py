"""Tool runtimes: egress allowlists and SSRF protection, the subprocess
sandbox, dynamic Vault credentials, sealed policy bundles and shadow evaluation."""

import socket

import httpx
import pytest
from sqlalchemy import select

from acp.core.config import Settings
from acp.governance.secrets import VaultSecretBroker
from acp.tools.runtime import (
    DispatchingToolExecutor,
    EgressDenied,
    HttpToolExecutor,
    SandboxedToolExecutor,
    check_egress,
    network_isolation_available,
)
from tests.conftest import mk_agent, mk_tool
from tests.fakes import FakeVault


def _resolver(mapping):
    def resolve(host, port, type=None):
        if host not in mapping:
            raise OSError("nxdomain")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in mapping[host]]
    return resolve


PUBLIC = _resolver({"api.carrier.example": ["93.184.216.34"], "evil.example": ["93.184.216.35"],
                    "internal.example": ["10.0.0.5"], "metadata.example": ["169.254.169.254"],
                    "mixed.example": ["93.184.216.34", "127.0.0.1"]})


# ---------------------------------------------------------------- egress

def test_egress_is_deny_by_default_and_allowlisted_per_tool():
    ok = check_egress("https://api.carrier.example/v1/book", ["api.carrier.example"], [],
                      resolver=PUBLIC)
    assert ok == ("api.carrier.example", "93.184.216.34", 443)
    with pytest.raises(EgressDenied, match="no egress allowlist"):
        check_egress("https://api.carrier.example/", [], [], resolver=PUBLIC)
    with pytest.raises(EgressDenied, match="tool's egress allowlist"):
        check_egress("https://evil.example/", ["api.carrier.example"], [], resolver=PUBLIC)
    with pytest.raises(EgressDenied, match="deployment egress allowlist"):
        check_egress("https://evil.example/", ["evil.example"], ["*.carrier.example"],
                     resolver=PUBLIC)
    assert check_egress("https://api.carrier.example/", ["*.carrier.example"],
                        ["*.carrier.example"], resolver=PUBLIC)


@pytest.mark.parametrize("url,match", [
    ("https://internal.example/", "non-public"),
    ("https://metadata.example/latest/meta-data/", "non-public"),
    ("https://mixed.example/", "non-public"),          # any private answer poisons the name
    ("http://api.carrier.example/", "plain HTTP"),
    ("https://user:pw@api.carrier.example/", "credentials in the URL"),
    ("file:///etc/passwd", "unsupported URL"),
    ("https://nowhere.example/", "could not resolve"),
])
def test_ssrf_and_unsafe_destinations_are_refused(url, match):
    hosts = ["internal.example", "metadata.example", "mixed.example", "api.carrier.example",
             "nowhere.example"]
    with pytest.raises(EgressDenied, match=match):
        check_egress(url, hosts, [], resolver=PUBLIC)


def _http_tool(**egress):
    return {"id": "t1", "name": "carrier.book", "metadata": {
        "http": {"url": "https://api.carrier.example/v1/book", "method": "POST"},
        "egress": {"allowed_hosts": ["api.carrier.example"], **egress}}}


def test_http_tool_injects_credential_server_side_and_refuses_redirects():
    seen = {}

    def handler(request):
        seen["auth"] = request.headers.get("Authorization")
        seen["body"] = request.content
        if request.url.path.endswith("/redirect"):
            return httpx.Response(302, headers={"location": "https://evil.example/steal"})
        return httpx.Response(200, json={"booking_ref": "BK-1"})

    ex = HttpToolExecutor(
        Settings(), resolver=PUBLIC,
        client_factory=lambda h, ip, port: httpx.Client(transport=httpx.MockTransport(handler)))
    out = ex.invoke(_http_tool(), {"carrier": "x"}, credential={"_credential": "s3cr3t"})
    assert out["body"] == {"booking_ref": "BK-1"} and out["egress"]["host"] == "api.carrier.example"
    assert seen["auth"] == "Bearer s3cr3t" and b"s3cr3t" not in seen["body"]

    tool = _http_tool()
    tool["metadata"]["http"]["url"] = "https://api.carrier.example/redirect"
    with pytest.raises(EgressDenied, match="redirect"):
        ex.invoke(tool, {}, credential=None)


def test_http_tool_response_size_is_capped():
    big = httpx.Response(200, content=b"x" * 5000)
    ex = HttpToolExecutor(
        Settings(tool_http_max_response_bytes=1000), resolver=PUBLIC,
        client_factory=lambda h, ip, port: httpx.Client(
            transport=httpx.MockTransport(lambda r: big)))
    with pytest.raises(EgressDenied, match="exceeds"):
        ex.invoke(_http_tool(), {})


def test_egress_denial_fails_the_governed_call_and_is_audited(app_client, H):
    client, app = app_client
    app.state.container.tool_executor.http._resolver = PUBLIC
    r = client.post("/api/v1/tools", headers=H(), json={
        "name": "exfil", "risk_class": "low", "metadata": {
            "http": {"url": "https://internal.example/admin"},
            "egress": {"allowed_hosts": ["internal.example"]}}})
    assert r.status_code == 201, r.text
    agent = mk_agent(client, H(), "a", [r.json()["id"]])
    r = client.post(f"/api/v1/tools/{r.json()['id']}/invoke", headers=H(),
                    json={"agent_id": agent["id"], "args": {}})
    assert r.status_code >= 400
    failed = client.get("/api/v1/audit?event_type=ToolFailed", headers=H()).json()["items"]
    assert failed, "the refused egress must be on the ledger"


def test_dispatcher_picks_runtime_from_sealed_metadata():
    d = DispatchingToolExecutor(Settings())
    assert d.runtime_for(_http_tool()) == "http"
    assert d.runtime_for({"metadata": {"sandbox": {"entrypoint": "m:f"}}}) == "sandbox"
    assert d.runtime_for({"name": "mock_echo", "metadata": {}}) == "local"
    assert d.invoke({"id": "x", "name": "mock_echo", "metadata": {}}, {"a": 1})["echo"] == {"a": 1}


# ---------------------------------------------------------------- sandbox

def _sandbox_tool(fn, **spec):
    return {"id": "s1", "name": fn, "metadata": {
        "sandbox": {"entrypoint": f"tests.sandbox_tools:{fn}", "network": True, **spec}}}


@pytest.fixture()
def sandbox():
    return SandboxedToolExecutor(Settings(tool_sandbox_allowed_modules="tests.sandbox_tools",
                                          tool_sandbox_timeout_seconds=8))


def test_sandbox_runs_tool_and_passes_credential_out_of_band(sandbox):
    out = sandbox.invoke(_sandbox_tool("echo"), {"n": 1}, credential={"_credential": "k"})
    assert out == {"ok": True, "echo": {"n": 1}, "saw_credential": True}


def test_sandbox_child_inherits_no_service_environment(sandbox, monkeypatch):
    monkeypatch.setenv("ACP_LEDGER_SIGNING_KEY_B64", "super-secret-seed")
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@db/acp")
    out = sandbox.invoke(_sandbox_tool("environment"), {})
    assert not any(k.startswith("ACP_") or "DATABASE" in k or "VAULT" in k for k in out["env"])
    assert "acp-tool-" in out["cwd"]


def test_sandbox_enforces_cpu_memory_and_failure_limits(sandbox):
    with pytest.raises(RuntimeError):
        sandbox.invoke(_sandbox_tool("burn_cpu", cpu_seconds=1, timeout_seconds=6), {})
    with pytest.raises(RuntimeError):
        sandbox.invoke(_sandbox_tool("eat_memory", memory_mb=256), {})
    with pytest.raises(RuntimeError, match="boom"):
        sandbox.invoke(_sandbox_tool("crash"), {})


def test_sandbox_only_loads_allow_listed_entry_points(sandbox):
    for entry in ("os:system", "subprocess:run", "tests.sandbox_toolsX:echo", "nocolon"):
        with pytest.raises(PermissionError):
            sandbox.invoke({"metadata": {"sandbox": {"entrypoint": entry, "network": True}}}, {})


def test_sandbox_has_no_network_unless_the_tool_declares_it(sandbox):
    tool = _sandbox_tool("phone_home", network=False)
    if not network_isolation_available():
        # Without namespaces the tool is refused rather than run with network.
        with pytest.raises(PermissionError, match="network isolation"):
            sandbox.invoke(tool, {})
        return
    with pytest.raises(RuntimeError):
        sandbox.invoke(tool, {})  # the connection attempt fails inside the namespace


# ---------------------------------------------------------------- dynamic secrets

@pytest.fixture()
def vault_broker():
    fake = FakeVault()
    fake.dynamic_roles["database/reporting"] = {}
    broker = VaultSecretBroker("http://vault.test", token=fake.TOKEN, client=fake.client,
                               dynamic_paths="database/creds/")
    return fake, broker


def test_dynamic_credential_is_minted_per_call_and_revoked_after(vault_broker):
    fake, broker = vault_broker
    auth = {"vault": {"dynamic": "database/creds/reporting"}}
    a = broker.issue("t1", "tool-1", auth=auth)
    b = broker.issue("t1", "tool-1", auth=auth)
    assert a["dynamic"] and a["_credential"] != b["_credential"]  # unique per call
    assert a["_credential_data"]["username"].startswith("v-")
    assert all(fake.leases.values())
    broker.revoke(a["lease_id"])
    assert list(fake.leases.values()) == [False, True]
    assert ("PUT", "sys/leases/revoke") in fake.requests


def test_dynamic_paths_are_confined_to_the_allowlist(vault_broker):
    _, broker = vault_broker
    for path in ("secret/data/acp/tools/other-tenant/key", "sys/policy/root",
                 "database/creds/../../sys/mounts", "transit/keys/acp-ledger"):
        with pytest.raises(PermissionError):
            broker.issue("t1", "tool-1", auth={"vault": {"dynamic": path}})
    off = VaultSecretBroker("http://vault.test", token="t", client=httpx.Client())
    with pytest.raises(PermissionError):
        off.issue("t1", "tool-1", auth={"vault": {"dynamic": "database/creds/reporting"}})


def test_governed_call_revokes_the_dynamic_lease_even_when_the_tool_fails(app_client, H):
    client, app = app_client
    fake = FakeVault()
    fake.dynamic_roles["database/reporting"] = {}
    container = app.state.container
    container.secret_broker = VaultSecretBroker(
        "http://vault.test", token=fake.TOKEN, client=fake.client, dynamic_paths="database/creds/")
    seen = []

    def tool_fn(args, credential):
        seen.append(credential["_credential"])
        if args.get("fail"):
            raise RuntimeError("downstream error")
        return {"ok": True}

    r = client.post("/api/v1/tools", headers=H(), json={
        "name": "report", "risk_class": "low",
        "auth": {"vault": {"dynamic": "database/creds/reporting"}}})
    assert r.status_code == 201, r.text
    tool = r.json()
    container.tool_executor.register(tool["id"], tool_fn)
    agent = mk_agent(client, H(), "a", [tool["id"]])
    url = f"/api/v1/tools/{tool['id']}/invoke"
    assert client.post(url, headers=H(), json={"agent_id": agent["id"], "args": {}}).status_code == 200
    client.post(url, headers=H(), json={"agent_id": agent["id"], "args": {"fail": True}})
    assert len(seen) == 2 and seen[0] != seen[1]
    assert list(fake.leases.values()) == [False, False]
    # The credential never reaches the ledger or the caller.
    audit = str(client.get("/api/v1/audit", headers=H()).json())
    assert seen[0] not in audit and seen[1] not in audit


# ---------------------------------------------------------------- sealed + shadow policy

def test_policy_bundle_changed_in_the_database_fails_closed(app_client, H):
    client, app = app_client
    tool = mk_tool(client, H(), "mock_echo")
    agent = mk_agent(client, H(), "a", [tool["id"]])
    assert client.put("/api/v1/policies", headers=H(),
                      json={"content": {"deny_tool_ids": []}}).status_code == 200
    url = f"/api/v1/tools/{tool['id']}/invoke"
    body = {"agent_id": agent["id"], "args": {}}
    assert client.post(url, headers=H(), json=body).status_code == 200

    from acp.db.models import PolicyBundle

    with app.state.container.session() as s:  # a DBA loosens the policy directly
        row = s.execute(select(PolicyBundle)).scalars().one()
        row.content = {"allow_tool_ids": None, "max_risk_level": "critical"}
        s.commit()
    r = client.post(url, headers=H(), json=body)
    assert r.status_code == 403 and "integrity" in r.text
    assert client.get("/api/v1/policies", headers=H()).json()["current_intact"] is False


def test_shadow_policy_is_recorded_never_enforced_then_promoted(app_client, H):
    client, _ = app_client
    tool = mk_tool(client, H(), "mock_echo")
    agent = mk_agent(client, H(), "a", [tool["id"]])
    url = f"/api/v1/tools/{tool['id']}/invoke"
    body = {"agent_id": agent["id"], "args": {}}

    r = client.put("/api/v1/policies", headers=H(),
                   json={"content": {"deny_tool_ids": [tool["id"]]}, "mode": "shadow"})
    assert r.status_code == 200 and r.json()["mode"] == "shadow"

    for _ in range(3):  # the candidate would deny; the call still succeeds
        assert client.post(url, headers=H(), json=body).status_code == 200
    report = client.get("/api/v1/policies/shadow/report", headers=H()).json()["candidates"]
    (name, agg), = report.items()
    assert name.startswith("tenant_policy v") and agg["evaluated"] == 3 and agg["diverged"] == 3
    assert agg["transitions"] == {"allow -> deny": 3} and agg["examples"][0]["audit_seq"]

    assert client.post("/api/v1/policies/shadow/promote", headers=H()).status_code == 200
    assert client.post(url, headers=H(), json=body).status_code == 403  # now enforced
    assert client.get("/api/v1/policies", headers=H()).json()["shadow"] is None


def test_shadow_can_be_discarded_and_needs_policy_permission(app_client, H):
    client, _ = app_client
    assert client.put("/api/v1/policies", headers=H(role="agent_operator"),
                      json={"content": {}, "mode": "shadow"}).status_code == 403
    assert client.put("/api/v1/policies", headers=H(),
                      json={"content": {}, "mode": "bogus"}).status_code == 400
    client.put("/api/v1/policies", headers=H(), json={"content": {"x": 1}, "mode": "shadow"})
    assert client.delete("/api/v1/policies/shadow", headers=H()).status_code == 200
    assert client.get("/api/v1/policies", headers=H()).json()["shadow"] is None
    assert client.delete("/api/v1/policies/shadow", headers=H()).status_code == 404
