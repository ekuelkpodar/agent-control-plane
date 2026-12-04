"""Model inventory, data residency and behavioural drift."""

from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from acp.core.utils import utcnow
from acp.governance import drift
from tests.conftest import API_KEY, bootstrap_headers, mk_agent, mk_task, mk_tool


@pytest.fixture()
def strict_client(tmp_path):
    """An app that requires model approval and declares a region."""
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    cfg = Settings(database_url=f"sqlite:///{tmp_path / 't.db'}", api_key=API_KEY,
                   require_model_approval=True, region="eu-west-1")
    reset_db_cache()
    client = TestClient(create_app(cfg), raise_server_exceptions=False)
    yield client
    client.close()


def _key(client, role, principal, tenant="tenant-a"):
    r = client.post("/api/v1/api-keys", headers=bootstrap_headers(tenant),
                    json={"principal": principal, "role": role})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['api_key']}"}


def test_unapproved_model_blocks_activation_then_independent_approval(strict_client):
    c = strict_client
    op = _key(c, "tenant_admin", "alice")
    other = _key(c, "tenant_admin", "bob")
    tool = mk_tool(c, op, "mock_get_quote")
    agent = mk_agent(c, op, "a1", [tool["id"]], activate=False)

    r = c.post(f"/api/v1/agents/{agent['id']}/activate", headers=op, json={})
    assert r.status_code == 403 and "not in the model inventory" in r.text

    m = c.post("/api/v1/models", headers=op, json={
        "provider": "mock", "name": "mock-llm-1", "version": "1", "risk_tier": "low",
        "region": "eu-west-1", "purpose": "tests"})
    assert m.status_code == 201, m.text
    mid = m.json()["id"]
    assert m.json()["status"] != "approved"
    r = c.post(f"/api/v1/agents/{agent['id']}/activate", headers=op, json={})
    assert r.status_code == 403 and "not approved" in r.text

    # the registrant cannot validate their own model
    r = c.post(f"/api/v1/models/{mid}/approve", headers=op, json={"validation": {}})
    assert r.status_code == 403
    r = c.post(f"/api/v1/models/{mid}/approve", headers=other,
               json={"validation": {"report": "MV-1"}})
    assert r.status_code == 200 and r.json()["approved_by"] == "bob"

    assert c.post(f"/api/v1/agents/{agent['id']}/activate", headers=op, json={}).status_code == 200

    # retiring the model stops the agent's model calls at run time
    task = mk_task(c, op, "get a quote", {"args": {}}, agent_id=agent["id"])
    assert c.post(f"/api/v1/models/{mid}/retire", headers=other).status_code == 200
    r = c.post(f"/api/v1/tasks/{task['id']}/execute", headers=op)
    body = r.json()
    assert body.get("status") == "denied", r.text
    assert "retired" in r.text
    assert c.get("/api/v1/audit/verify", headers=op).json()["ok"] is True


def test_roles_for_inventory(strict_client):
    c = strict_client
    viewer = _key(c, "viewer", "v")
    operator = _key(c, "agent_operator", "o")
    assert c.get("/api/v1/models", headers=viewer).status_code == 200
    assert c.post("/api/v1/models", headers=viewer,
                  json={"provider": "p", "name": "n"}).status_code == 403
    r = c.post("/api/v1/models", headers=operator, json={"provider": "p", "name": "n"})
    assert r.status_code == 201
    assert c.post(f"/api/v1/models/{r.json()['id']}/approve", headers=operator,
                  json={}).status_code == 403


def test_tenant_pinned_elsewhere_is_refused(strict_client):
    c = strict_client
    admin = _key(c, "tenant_admin", "alice")
    assert c.get("/api/v1/models", headers=admin).status_code == 200
    # a tenant admin cannot move their own tenant
    assert c.put("/api/v1/tenant/region", headers=admin,
                 json={"region": "us-east-1"}).status_code == 403
    r = c.put("/api/v1/tenant/region", headers=bootstrap_headers(), json={"region": "us-east-1"})
    assert r.status_code == 200, r.text
    r = c.get("/api/v1/models", headers=admin)
    assert r.status_code == 421 and "data residency" in r.text
    # other tenants are unaffected; the platform admin can still unpin
    assert c.get("/api/v1/models", headers=_key(c, "viewer", "v", "tenant-b")).status_code == 200
    assert c.put("/api/v1/tenant/region", headers=bootstrap_headers(),
                 json={"region": "eu-west-1"}).status_code == 200
    assert c.get("/api/v1/models", headers=admin).status_code == 200


def test_pinned_tenant_needs_model_in_region(strict_client):
    c = strict_client
    op, other = _key(c, "tenant_admin", "alice"), _key(c, "tenant_admin", "bob")
    c.put("/api/v1/tenant/region", headers=bootstrap_headers(), json={"region": "eu-west-1"})
    m = c.post("/api/v1/models", headers=op, json={
        "provider": "mock", "name": "mock-llm-1", "region": "us-east-1"}).json()
    assert c.post(f"/api/v1/models/{m['id']}/approve", headers=other, json={}).status_code == 200
    tool = mk_tool(c, op, "mock_get_quote")
    agent = mk_agent(c, op, "a1", [tool["id"]], activate=False)
    r = c.post(f"/api/v1/agents/{agent['id']}/activate", headers=op, json={})
    assert r.status_code == 403 and "data residency" in r.text


def test_js_divergence_bounds():
    assert drift.js_divergence({"a": 5}, {"a": 50}) == 0.0
    assert drift.js_divergence({"a": 5}, {"b": 5}) == pytest.approx(1.0)
    assert 0 < drift.js_divergence({"a": 5, "b": 5}, {"a": 9, "b": 1}) < 1


def test_drift_detected_and_recorded_once(app_client, H, monkeypatch):
    from acp.worker.__main__ import detect_drift

    client, app = app_client
    container = app.state.container
    h = H()
    tool = mk_tool(client, h, "mock_get_quote")
    agent = mk_agent(client, h, "a1", [tool["id"]])
    cfg = container.settings
    now = utcnow()

    def put(name, when, event="ToolInvoked"):
        # The ledger is append-only, so history is written with the clock moved.
        monkeypatch.setattr("acp.governance.audit.utcnow", lambda: when)
        with container.session() as s:
            container.audit_ledger.append(
                s, tenant_id="tenant-a", event_type=event,
                actor={"type": "principal", "principal": "p", "agent_id": agent["id"]},
                action="tool.invoke", inputs={}, result="ok", context={"tool_name": name})
            s.commit()

    for i in range(40):
        put("mock_get_quote", now - timedelta(days=3, minutes=-i))
    for i in range(40):
        put("mock_book_shipment", now - timedelta(minutes=40 - i))
    monkeypatch.undo()

    with container.session() as s:
        res = drift.assess(s, cfg, "tenant-a", agent["id"])
    assert res["sufficient_data"] and res["drifted"], res
    assert res["tool_use_divergence"] > 0.9
    assert any("not used in the baseline" in x for x in res["signals"])

    r = client.get(f"/api/v1/agents/{agent['id']}/drift", headers=h)
    assert r.status_code == 200 and r.json()["drifted"] is True

    assert detect_drift(container) == 1
    assert detect_drift(container) == 0  # once per window
    quiet = SimpleNamespace(**{**cfg.model_dump(), "drift_min_events": 10_000})
    with container.session() as s:
        assert drift.assess(s, quiet, "tenant-a", agent["id"])["drifted"] is False


def test_evaluation_gates_must_be_met_before_a_model_is_approved(tmp_path):
    import json

    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    gates = {"low": {"task_success": 0.8},
             "high": {"task_success": {"min": 0.95}, "harmful_output_rate": {"max": 0.01}}}
    cfg = Settings(database_url=f"sqlite:///{tmp_path / 't.db'}", api_key=API_KEY,
                   model_evaluation_gates=json.dumps(gates))
    reset_db_cache()
    with TestClient(create_app(cfg), raise_server_exceptions=False) as c:
        alice, bob = _key(c, "tenant_admin", "alice"), _key(c, "tenant_admin", "bob")
        viewer = _key(c, "viewer", "vera")
        mid = c.post("/api/v1/models", headers=alice, json={
            "provider": "mock", "name": "m", "version": "1", "risk_tier": "high"}).json()["id"]
        url = f"/api/v1/models/{mid}"

        # No results yet: both gates are open, approval is refused and says why.
        g = c.get(f"{url}/gates", headers=viewer).json()
        assert g["passed"] is False and {x["metric"] for x in g["checks"]} == {
            "task_success", "harmful_output_rate"}
        r = c.post(f"{url}/approve", headers=bob, json={})
        assert r.status_code == 403 and "task_success (no result)" in r.text

        # Good enough for a low-risk model, not for a high-risk one (tiers inherit upward).
        r = c.post(f"{url}/evaluations", headers=alice, json={
            "suite": "regression-v3", "dataset_digest": "sha256:abc",
            "metrics": {"task_success": 0.9, "harmful_output_rate": 0.0}})
        assert r.status_code == 201 and r.json()["gates"]["passed"] is False
        assert c.post(f"{url}/approve", headers=bob, json={}).status_code == 403

        # The approver cannot assert the result instead of recording one.
        r = c.post(f"{url}/approve", headers=bob, json={"validation": {
            "evaluations": [{"metrics": {"task_success": 1.0, "harmful_output_rate": 0}}],
            "gates": []}})
        assert r.status_code == 403

        assert c.post(f"{url}/evaluations", headers=viewer, json={
            "suite": "s", "metrics": {"task_success": 1.0}}).status_code == 403
        assert c.post(f"{url}/evaluations", headers=alice, json={
            "suite": "s", "metrics": {}}).status_code == 400

        # A later run that regresses one metric re-closes its gate.
        c.post(f"{url}/evaluations", headers=alice, json={
            "suite": "regression-v4", "metrics": {"task_success": 0.97}})
        c.post(f"{url}/evaluations", headers=alice, json={
            "suite": "safety-v2", "metrics": {"harmful_output_rate": 0.05}})
        assert c.post(f"{url}/approve", headers=bob, json={}).status_code == 403
        c.post(f"{url}/evaluations", headers=alice, json={
            "suite": "safety-v3", "metrics": {"harmful_output_rate": 0.002}})

        r = c.post(f"{url}/approve", headers=bob, json={"validation": {"report": "MV-7"}})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["status"] == "approved" and body["validation"]["report"] == "MV-7"
        assert len(body["validation"]["evaluations"]) == 4
        assert all(x["passed"] for x in body["validation"]["gates"])

        events = [e["event_type"] for e in c.get(
            "/api/v1/audit?limit=100", headers=alice).json()["items"]]
        assert events.count("ModelEvaluationRecorded") == 4


def test_evaluation_gate_configuration_errors_are_not_silent():
    from acp.governance import model_inventory as mi

    with pytest.raises(ValueError, match="not valid JSON"):
        mi.evaluation_gates(SimpleNamespace(model_evaluation_gates="{"), "low")
    with pytest.raises(ValueError, match="min and/or max"):
        mi.evaluation_gates(SimpleNamespace(model_evaluation_gates='{"low": {"x": {"atleast": 1}}}'),
                            "low")
    assert mi.evaluation_gates(SimpleNamespace(model_evaluation_gates=""), "critical") == {}


def test_falling_output_quality_is_a_drift_signal(app_client, H, monkeypatch):
    from acp.worker.__main__ import detect_drift

    client, app = app_client
    container = app.state.container
    h = H()
    tool = mk_tool(client, h, "mock_get_quote")
    agent = mk_agent(client, h, "a1", [tool["id"]])
    url = f"/api/v1/agents/{agent['id']}/quality"
    now = utcnow()

    def score(value, when):
        monkeypatch.setattr("acp.governance.audit.utcnow", lambda: when)
        r = client.post(url, headers=h, json={"metric": "groundedness", "score": value,
                                              "source": "evaluator"})
        assert r.status_code == 201, r.text

    for i in range(25):
        score(0.9, now - timedelta(days=3, minutes=i))
    for i in range(25):
        score(0.6, now - timedelta(minutes=30 - i))
    monkeypatch.undo()

    res = client.get(f"/api/v1/agents/{agent['id']}/drift", headers=h).json()
    assert res["drifted"] is True
    assert res["quality_deltas"]["groundedness"] == pytest.approx(-0.3)
    assert res["current"]["quality"]["groundedness"]["samples"] == 25
    assert any("output quality (groundedness) fell from 0.90 to 0.60" in s for s in res["signals"])
    assert detect_drift(container) == 1

    # Too few scores, or an improvement, is not a signal.
    few = SimpleNamespace(**{**container.settings.model_dump(), "drift_quality_min_samples": 100})
    with container.session() as s:
        assert drift.assess(s, few, "tenant-a", agent["id"])["drifted"] is False

    for bad in ({"score": 1.5}, {"score": -0.1}, {"score": 0.5, "metric": ""}):
        assert client.post(url, headers=h, json=bad).status_code == 400
    assert client.post("/api/v1/agents/nope/quality", headers=h,
                       json={"score": 0.5}).status_code == 404
    assert client.post(url, headers=H(role="viewer"), json={"score": 0.5}).status_code == 403
