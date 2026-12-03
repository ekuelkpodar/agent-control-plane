"""The OPA adapter against a real OPA server loaded with the shipped bundle.

Skipped unless an ``opa`` binary is on PATH or ACP_TEST_OPA_BIN points to one.
CI installs OPA and runs these.
"""

import os
import pathlib
import shutil
import socket
import subprocess
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from tests.conftest import API_KEY, mk_agent, mk_tool

OPA = os.environ.get("ACP_TEST_OPA_BIN") or shutil.which("opa")
pytestmark = pytest.mark.skipif(not OPA, reason="no opa binary available")
POLICIES = pathlib.Path(__file__).resolve().parents[2] / "integrations/opa/policies"


@pytest.fixture(scope="module")
def opa_url(tmp_path_factory):
    bundle = tmp_path_factory.mktemp("bundle")
    shutil.copy(POLICIES / "booking.rego", bundle / "booking.rego")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([OPA, "run", "--server", f"--addr=127.0.0.1:{port}", str(bundle)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            if httpx.get(url + "/health", timeout=0.5).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    yield url
    proc.terminate()
    proc.wait(timeout=5)


def test_shipped_rego_passes_its_own_tests():
    out = subprocess.run([OPA, "test", str(POLICIES)], capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr


def test_governed_flow_with_opa_as_decision_point(opa_url, tmp_path):
    """The whole pipeline with OPA deciding. (Before the adapter fix it read the
    package's default `decision` instead of its `result` rule and denied everything.)"""
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache
    from acp.governance.policy import OPAEngine

    reset_db_cache()
    app = create_app(Settings(database_url=f"sqlite:///{tmp_path}/t.db", api_key=API_KEY,
                              opa_url=opa_url))
    assert isinstance(app.state.container.policy_engine, OPAEngine)
    with TestClient(app) as client:
        boot = {"Authorization": f"Bearer {API_KEY}", "X-Tenant-ID": "t"}

        def key(principal, role):
            r = client.post("/api/v1/api-keys", headers=boot,
                            json={"principal": principal, "role": role})
            return {"Authorization": f"Bearer {r.json()['api_key']}"}

        admin, approver = key("admin", "tenant_admin"), key("ann", "approver")
        echo = mk_tool(client, admin, "mock_echo")
        pay = mk_tool(client, admin, "mock_book_shipment", risk_class="high",
                      metadata={"financial": True})
        agent = mk_agent(client, admin, "a", [echo["id"], pay["id"]])
        other = mk_agent(client, admin, "b", [echo["id"]])

        def invoke(tool, ag, args, approval_id=None):
            return client.post(f"/api/v1/tools/{tool['id']}/invoke", headers=admin,
                               json={"agent_id": ag["id"], "args": args,
                                     "approval_id": approval_id})

        r = invoke(echo, agent, {"x": 1})
        assert r.status_code == 200, r.text
        entry = client.get(f"/api/v1/audit/{r.json()['audit_seq']}", headers=admin).json()
        assert entry["policy"]["refs"] == ["platform.guardrail.allow"]
        v1 = entry["policy"]["version_hash"]

        assert invoke(pay, other, {}).status_code == 403  # not granted
        r = invoke(pay, agent, {"carrier": "x", "price": 5})
        assert r.status_code == 202, r.text
        ap = r.json()["detail"]["approval_id"]
        assert client.post(f"/api/v1/approvals/{ap}/approve", headers=approver,
                           json={}).status_code == 200
        assert invoke(pay, agent, {"carrier": "x", "price": 5}, ap).status_code == 200

        # Changing the loaded policy changes the recorded version.
        app.state.container.policy_engine._revision_ttl = 0
        httpx.put(opa_url + "/v1/policies/extra.rego", content="package acp.extra\n\nx := 1\n")
        r = invoke(echo, agent, {"x": 2})
        entry = client.get(f"/api/v1/audit/{r.json()['audit_seq']}", headers=admin).json()
        assert entry["policy"]["version_hash"] != v1


def test_opa_down_denies(tmp_path):
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    reset_db_cache()
    app = create_app(Settings(database_url=f"sqlite:///{tmp_path}/t.db", api_key=API_KEY,
                              opa_url="http://127.0.0.1:1"))
    with TestClient(app) as client:
        h = {"Authorization": f"Bearer {API_KEY}", "X-Tenant-ID": "t"}
        tool = mk_tool(client, h, "mock_echo")
        agent = mk_agent(client, h, "a", [tool["id"]])
        r = client.post(f"/api/v1/tools/{tool['id']}/invoke", headers=h,
                        json={"agent_id": agent["id"], "args": {}})
        assert r.status_code == 403 and "unreachable" in r.text
