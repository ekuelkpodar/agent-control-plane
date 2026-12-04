"""Security: approvals, bindings, seals, schema validation, kill switches, posture."""

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from tests.conftest import API_KEY, mk_agent, mk_task, mk_tool


def _financial_setup(client, H):
    tool = mk_tool(client, H(), "mock_book_shipment", risk_class="high",
                   metadata={"financial": True})
    agent = mk_agent(client, H(), "booker", [tool["id"]])
    return tool, agent


def _invoke(client, headers, tool, agent, args, approval_id=None):
    body = {"agent_id": agent["id"], "args": args}
    if approval_id:
        body["approval_id"] = approval_id
    return client.post(f"/api/v1/tools/{tool['id']}/invoke", headers=headers, json=body)


def _approval_id(r):
    assert r.status_code == 202, r.text
    return r.json().get("approval_id") or r.json()["detail"]["approval_id"]


# ---------------------------------------------------------------- approvals

def test_requester_cannot_approve_own_request(app_client, H):
    """The original finding: one caller requested, approved and named the approver."""
    client, _ = app_client
    tool, agent = _financial_setup(client, H)
    ap = _approval_id(_invoke(client, H(), tool, agent, {"carrier": "x", "price": 1}))
    r = client.post(f"/api/v1/approvals/{ap}/approve", headers=H(),
                    json={"decided_by": "cfo@bank.example"})
    assert r.status_code == 403 and "separation of duties" in r.text
    denied = client.get("/api/v1/audit?event_type=PermissionDenied", headers=H()).json()["items"]
    assert any(e["action"] == "approval.decide" for e in denied)


def test_approver_is_the_authenticated_caller_not_the_request_body(app_client, H):
    client, _ = app_client
    tool, agent = _financial_setup(client, H)
    ap = _approval_id(_invoke(client, H(), tool, agent, {"carrier": "x", "price": 1}))
    r = client.post(f"/api/v1/approvals/{ap}/approve", headers=H(role="approver"),
                    json={"decided_by": "cfo@bank.example"})
    assert r.status_code == 200
    assert r.json()["decided_by"] == "approver@tenant-a"
    assert r.json()["requested_by"] == "tenant_admin@tenant-a"
    granted = client.get("/api/v1/audit?event_type=ApprovalGranted", headers=H()).json()["items"]
    assert granted[0]["actor"]["principal"] == "approver@tenant-a"
    assert "cfo@bank.example" not in str(granted)


def test_approval_covers_one_exact_call_once(app_client, H):
    client, _ = app_client
    tool, agent = _financial_setup(client, H)
    args = {"carrier": "swift", "price": 95}
    ap = _approval_id(_invoke(client, H(), tool, agent, args))
    # Not yet approved.
    assert _invoke(client, H(), tool, agent, args, ap).status_code == 403
    client.post(f"/api/v1/approvals/{ap}/approve", headers=H(role="approver"), json={})
    # Approved for price 95, not for price 9500.
    r = _invoke(client, H(), tool, agent, {"carrier": "swift", "price": 9500}, ap)
    assert r.status_code == 403 and "exact tool call" in r.text
    r = _invoke(client, H(), tool, agent, args, ap)
    assert r.status_code == 200 and r.json()["result"]["booking_ref"]
    # Single use.
    r = _invoke(client, H(), tool, agent, args, ap)
    assert r.status_code == 403 and "already used" in r.text


def test_two_person_approval_for_critical_risk(tmp_path):
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    reset_db_cache()
    app = create_app(Settings(database_url=f"sqlite:///{tmp_path}/t.db", api_key=API_KEY,
                              approvals_required_by_risk="critical:2,high:2,medium:2,low:2"))
    with TestClient(app) as client:
        boot = {"Authorization": f"Bearer {API_KEY}", "X-Tenant-ID": "t"}

        def key(principal, role):
            r = client.post("/api/v1/api-keys", headers=boot,
                            json={"principal": principal, "role": role})
            return {"Authorization": f"Bearer {r.json()['api_key']}"}

        admin, a1, a2 = key("admin", "tenant_admin"), key("ann", "approver"), key("bob", "approver")
        tool, agent = _financial_setup(client, lambda **_: admin)
        ap = _approval_id(_invoke(client, admin, tool, agent, {"carrier": "x", "price": 1}))
        r = client.post(f"/api/v1/approvals/{ap}/approve", headers=a1, json={})
        assert r.json()["status"] == "requested" and r.json()["approvals_received"] == 1
        # The same approver cannot supply the second approval.
        assert client.post(f"/api/v1/approvals/{ap}/approve", headers=a1, json={}).status_code == 403
        r = client.post(f"/api/v1/approvals/{ap}/approve", headers=a2, json={})
        assert r.json()["status"] == "approved" and r.json()["decided_by"] == "ann, bob"


def test_plan_changed_after_approval_voids_it(app_client, H):
    client, app = app_client
    tool, agent = _financial_setup(client, H)
    task = mk_task(client, H(), "book a shipment with carrier", agent_id=agent["id"])
    task = client.post(f"/api/v1/tasks/{task['id']}/execute", headers=H()).json()
    assert task["status"] == "awaiting_approval"
    ap = task["approvals"][0]["id"]
    client.post(f"/api/v1/approvals/{ap}/approve", headers=H(role="approver"), json={})
    from acp.db.models import Task
    with app.state.container.session() as s:  # plan altered behind the approver's back
        row = s.get(Task, task["id"])
        row.plan = {**row.plan, "steps": [{**st, "args": {"price": 10**6}} for st in row.plan["steps"]]}
        s.commit()
    task = client.post(f"/api/v1/tasks/{task['id']}/execute", headers=H()).json()
    assert task["status"] == "denied" and "binding mismatch" in task["error"]


# ---------------------------------------------------------------- choke point

def test_registry_record_changed_in_database_is_refused(app_client, H):
    """Granting a tool or lowering its risk class by SQL bypasses RBAC and the
    audit trail; the integrity seal makes the choke point refuse it."""
    client, app = app_client
    low = mk_tool(client, H(), "mock_echo")
    tool, _ = _financial_setup(client, H)
    agent = mk_agent(client, H(), "narrow", [low["id"]])
    assert _invoke(client, H(), low, agent, {"a": 1}).status_code == 200
    with app.state.container.session() as s:
        s.execute(text("UPDATE tools SET risk_class='low', metadata='{}' WHERE id=:i"),
                  {"i": tool["id"]})
        s.execute(text("UPDATE agents SET tool_ids=:t WHERE id=:i"),
                  {"t": f'["{low["id"]}", "{tool["id"]}"]', "i": agent["id"]})
        s.commit()
    r = _invoke(client, H(), tool, agent, {"carrier": "x", "price": 1})
    assert r.status_code == 403 and "integrity seal" in r.text
    events = client.get("/api/v1/audit?event_type=SecurityViolationDetected", headers=H()).json()
    assert events["items"]


def test_tool_arguments_validated_against_schema(app_client, H):
    client, _ = app_client
    r = client.post("/api/v1/tools", headers=H(), json={
        "name": "mock_echo", "schema": {
            "type": "object", "required": ["amount"], "additionalProperties": False,
            "properties": {"amount": {"type": "number", "maximum": 100}}}})
    tool = r.json()
    agent = mk_agent(client, H(), "a", [tool["id"]])
    assert _invoke(client, H(), tool, agent, {"amount": 50}).status_code == 200
    for bad in ({"amount": 500}, {"amount": "50"}, {}, {"amount": 1, "to_account": "attacker"}):
        r = _invoke(client, H(), tool, agent, bad)
        assert r.status_code == 403 and "schema validation" in r.text, bad
    r = client.post("/api/v1/tools", headers=H(), json={"name": "bad", "schema": {"type": "nope"}})
    assert r.status_code == 400


def test_evidence_of_tool_call_is_retrievable_and_redacted(app_client, H):
    client, _ = app_client
    r = client.post("/api/v1/tools", headers=H(), json={
        "name": "mock_echo", "schema": {"type": "object", "properties": {
            "patient": {"type": "string", "x-sensitive": True}, "ward": {"type": "string"}}}})
    tool = r.json()
    agent = mk_agent(client, H(), "a", [tool["id"]])
    seq = _invoke(client, H(), tool, agent, {"patient": "Jane Doe", "ward": "B2"}).json()["audit_seq"]
    entry = client.get(f"/api/v1/audit/{seq}", headers=H(role="auditor")).json()
    assert entry["context"]["tool_version"] == 1 and entry["context"]["agent_version"] == 1
    assert entry["policy"]["version_hash"] and entry["delegation_chain"][0]["sub"] == "tenant_admin@tenant-a"
    ev = client.get(f"/api/v1/audit/{seq}/payload", headers=H(role="auditor")).json()
    assert ev["status"] == "ok" and ev["digest_matches"] is True
    assert ev["inputs"]["args"]["ward"] == "B2"
    assert ev["inputs"]["args"]["patient"]["__redacted__"] is True
    assert ev["inputs"]["result"]["ok"] is True  # the tool's output is evidence too
    # Operators cannot read evidence; reads are themselves audited.
    assert client.get(f"/api/v1/audit/{seq}/payload",
                      headers=H(role="agent_operator")).status_code == 403
    reads = client.get("/api/v1/audit?event_type=AuditEvidenceRead", headers=H()).json()["items"]
    assert reads[0]["actor"]["principal"] == "auditor@tenant-a"


def test_erasure_respects_legal_hold_and_keeps_chain(app_client, H):
    client, _ = app_client
    tool = mk_tool(client, H(), "mock_echo")
    agent = mk_agent(client, H(), "a", [tool["id"]])
    seq = _invoke(client, H(), tool, agent, {"note": "x"}).json()["audit_seq"]
    assert client.put("/api/v1/audit/legal-hold?engaged=true", headers=H()).status_code == 200
    assert client.delete(f"/api/v1/audit/{seq}/payload?reason=dsr", headers=H()).status_code == 409
    client.put("/api/v1/audit/legal-hold?engaged=false", headers=H())
    r = client.delete(f"/api/v1/audit/{seq}/payload?reason=dsr-1234", headers=H())
    assert r.json()["erased"] is True
    assert client.get(f"/api/v1/audit/{seq}/payload", headers=H()).json()["status"] == "absent"
    assert client.get("/api/v1/audit/verify", headers=H()).json()["ok"] is True


def test_admin_actions_are_audited(app_client, H):
    client, _ = app_client
    tool = mk_tool(client, H(), "mock_echo")
    mk_agent(client, H(), "a", [tool["id"]])
    client.post("/api/v1/budgets", headers=H(), json={"scope": "tenant", "scope_id": "tenant-a", "limit": 5})
    client.put("/api/v1/policies", headers=H(), json={"content": {"deny_tool_ids": ["x"]}})
    types = {e["event_type"] for e in client.get("/api/v1/audit?limit=200", headers=H()).json()["items"]}
    assert {"ToolRegistered", "AgentRegistered", "AgentActivated", "BudgetChanged",
            "PolicyChanged", "ApiKeyCreated"} <= types


def test_tenant_policy_is_versioned_and_enforced(app_client, H):
    client, _ = app_client
    tool = mk_tool(client, H(), "mock_echo")
    agent = mk_agent(client, H(), "a", [tool["id"]])
    r = client.put("/api/v1/policies", headers=H(), json={"content": {"deny_tool_ids": [tool["id"]]}})
    assert r.json()["version"] == 1
    assert _invoke(client, H(), tool, agent, {}).status_code == 403
    assert client.put("/api/v1/policies", headers=H(), json={"content": {}}).json()["version"] == 2
    assert _invoke(client, H(), tool, agent, {}).status_code == 200
    assert len(client.get("/api/v1/policies", headers=H(role="auditor")).json()["history"]) == 2


def test_policy_packs_without_opa_deny_instead_of_being_ignored(app_client, H):
    client, _ = app_client
    tool = mk_tool(client, H(), "mock_echo")
    agent = mk_agent(client, H(), "a", [tool["id"]])
    client.put("/api/v1/policies", headers=H(), json={"content": {"packs": ["hipaa"]}})
    r = _invoke(client, H(), tool, agent, {})
    assert r.status_code == 403 and "need the OPA engine" in r.text


# ---------------------------------------------------------------- kill switches

def test_kill_switches(app_client, H):
    client, _ = app_client
    tool = mk_tool(client, H(), "mock_echo")
    a1 = mk_agent(client, H(), "a1", [tool["id"]])
    a2 = mk_agent(client, H(), "a2", [tool["id"]])
    ks = "/api/v1/killswitch"

    # Agent switch: only that agent stops.
    client.post(ks, headers=H(role="agent_operator"),
                json={"scope": "agent", "agent_id": a1["id"], "engaged": True})
    r = _invoke(client, H(), tool, a1, {})
    assert r.status_code == 403 and "kill switch" in r.text
    assert _invoke(client, H(), tool, a2, {}).status_code == 200
    client.post(ks, headers=H(), json={"scope": "agent", "agent_id": a1["id"], "engaged": False})
    assert _invoke(client, H(), tool, a1, {}).status_code == 200

    # Tenant switch: operators may not use it; it stops tools and tasks; other tenants run.
    body = {"scope": "tenant", "engaged": True, "reason": "incident-42"}
    assert client.post(ks, headers=H(role="agent_operator"), json=body).status_code == 403
    assert client.post(ks, headers=H(), json=body).status_code == 200
    assert _invoke(client, H(), tool, a2, {}).status_code == 403
    task = mk_task(client, H(), "echo something", agent_id=a2["id"])
    r = client.post(f"/api/v1/tasks/{task['id']}/execute", headers=H())
    assert r.status_code == 403 and "incident-42" in r.text
    tb = mk_tool(client, H("tenant-b"), "mock_echo")
    ab = mk_agent(client, H("tenant-b"), "b", [tb["id"]])
    assert _invoke(client, H("tenant-b"), tb, ab, {}).status_code == 200
    client.post(ks, headers=H(), json={"scope": "tenant", "engaged": False})

    # Global switch: platform_admin only; stops every tenant.
    body = {"scope": "global", "engaged": True, "reason": "fleet stop"}
    assert client.post(ks, headers=H(), json=body).status_code == 403
    assert client.post(ks, headers=H(role="platform_admin"), json=body).status_code == 200
    assert _invoke(client, H(), tool, a2, {}).status_code == 403
    assert _invoke(client, H("tenant-b"), tb, ab, {}).status_code == 403
    client.post(ks, headers=H(role="platform_admin"), json={"scope": "global", "engaged": False})
    assert _invoke(client, H(), tool, a2, {}).status_code == 200
    changes = client.get("/api/v1/audit?event_type=KillSwitchChanged", headers=H()).json()["items"]
    assert len(changes) >= 4


def test_cancel_revokes_delegation_for_every_replica(app_client, H):
    """Revocation lives in the database, not in one process's memory."""
    client, app = app_client
    from acp.db.models import Delegation
    tool, agent = _financial_setup(client, H)
    task = mk_task(client, H(), "book a shipment with carrier", agent_id=agent["id"])
    client.post(f"/api/v1/tasks/{task['id']}/execute", headers=H())
    ap = client.get(f"/api/v1/tasks/{task['id']}", headers=H()).json()["approvals"][0]["id"]
    client.post(f"/api/v1/approvals/{ap}/approve", headers=H(role="approver"), json={})
    done = client.post(f"/api/v1/tasks/{task['id']}/execute", headers=H()).json()
    assert done["status"] == "completed", done
    container = app.state.container
    with container.session() as s:
        row = s.query(Delegation).filter(Delegation.task_id == task["id"]).one()
        assert row.subject == "tenant_admin@tenant-a"
        token = container.delegation_issuer.issue(
            tenant_id="tenant-a", subject="x", actor_agent_id=agent["id"], task_id=None,
            scope_tools=[tool["id"]], audience="acp-tool-gateway")["token"]
        from acp.core.errors import PolicyDenied
        with pytest.raises(PolicyDenied):  # validly signed but never recorded
            container.delegation_issuer.validate(token, tenant_id="tenant-a", session=s)


# ---------------------------------------------------------------- posture & config

def _prod(**kw):
    from acp.core.config import Settings

    base = dict(environment="production", database_url="postgresql+psycopg://u:p@db/acp",
                api_key="x" * 40, ledger_signing_key_b64="a", delegation_signing_key_b64="b",
                data_encryption_key_b64="c", opa_url="http://opa:8181", secret_broker="vault",
                audit_checkpoint_dir="/worm", tls_terminated_upstream=True)
    return Settings(**{**base, **kw})


def test_production_refuses_development_defaults():
    from acp.core import posture
    from acp.core.config import Settings
    from acp.core.container import build_container

    assert posture.findings(_prod()) == []
    for override, needle in [
        ({"database_url": "sqlite:///x.db"}, "SQLite"),
        ({"api_key": "dev-key-change-me"}, "bootstrap API key"),
        ({"ledger_signing_key_b64": None}, "LEDGER_SIGNING_KEY"),
        ({"delegation_signing_key_b64": None}, "DELEGATION_SIGNING_KEY"),
        ({"data_encryption_key_b64": None}, "DATA_ENCRYPTION_KEY"),
        ({"opa_url": None}, "OPA"),
        ({"secret_broker": "env"}, "SECRET_BROKER"),
        ({"audit_checkpoint_dir": None}, "checkpoint"),
        ({"tls_terminated_upstream": False}, "no TLS"),
    ]:
        found = posture.findings(_prod(**override))
        assert len(found) == 1 and needle in found[0], override
    with pytest.raises(posture.InsecureConfiguration):
        build_container(Settings(environment="production"))
    # A disabled bootstrap key does not need to be strong.
    assert posture.findings(_prod(api_key="dev-key-change-me", bootstrap_key_enabled=False)) == []


def test_conventional_env_names_configure_the_service(monkeypatch):
    """The original finding: DATABASE_URL / REDIS_URL / OPA_URL were silently ignored."""
    from acp.core.config import Settings

    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@pg/acp")
    monkeypatch.setenv("REDIS_URL", "redis://redis:6379/0")
    monkeypatch.setenv("OPA_URL", "http://opa:8181")
    s = Settings()
    assert (s.database_url, s.redis_url, s.opa_url) == (
        "postgresql+psycopg://u:p@pg/acp", "redis://redis:6379/0", "http://opa:8181")
    monkeypatch.setenv("ACP_DATABASE_URL", "postgresql+psycopg://u:p@other/acp")
    assert Settings().database_url.endswith("@other/acp")


def test_delegation_key_comes_from_settings(tmp_path):
    """The original finding: the delegation secret was hardcoded and could not be set."""
    import base64

    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.core.crypto import Ed25519Signer
    from acp.db import reset_db_cache

    seed = base64.b64encode(b"k" * 32).decode()
    reset_db_cache()
    app = create_app(Settings(database_url=f"sqlite:///{tmp_path}/t.db", api_key=API_KEY,
                              delegation_signing_key_b64=seed))
    assert app.state.container.delegation_issuer.key_id == Ed25519Signer(seed, purpose="t").key_id
    with TestClient(app) as client:
        jwks = client.get("/.well-known/jwks.json").json()  # public, no credential needed
        assert jwks["keys"][0]["kid"] == app.state.container.delegation_issuer.key_id


def test_opa_version_hash_identifies_the_loaded_policy():
    """The original finding: the recorded 'policy version' was a hash of the URL."""
    from acp.governance.policy import OPAEngine

    modules = {"raw": "package acp.authz\ndefault decision := \"deny\""}

    def handler(request):
        if request.url.path == "/v1/policies":
            return httpx.Response(200, json={"result": [{"id": "authz.rego", **modules}]})
        assert request.headers["Authorization"] == "Bearer opa-token"
        return httpx.Response(200, json={"result": {"decision": "allow"}})

    def engine():
        client = httpx.Client(transport=httpx.MockTransport(handler),
                              headers={"Authorization": "Bearer opa-token"})
        return OPAEngine("http://opa:8181", client=client, revision_ttl=0)

    e = engine()
    first = e.evaluate({"kind": "tool_invoke"})
    assert first.decision == "allow"
    modules["raw"] += "\n# a rule changed"
    assert e.evaluate({"kind": "tool_invoke"}).policy_version_hash != first.policy_version_hash


def test_opa_unreachable_or_malformed_fails_closed():
    from acp.governance.policy import OPAEngine

    def down(request):
        raise httpx.ConnectError("refused")

    e = OPAEngine("http://opa:8181", client=httpx.Client(transport=httpx.MockTransport(down)))
    assert e.evaluate({"kind": "tool_invoke"}).decision == "deny"
    odd = httpx.MockTransport(lambda r: httpx.Response(200, json={"result": {"decision": "sure"}}))
    assert OPAEngine("http://opa", client=httpx.Client(transport=odd)).evaluate({}).decision == "deny"


# ---------------------------------------------------------------- worker

def test_worker_runs_queued_tasks_and_recovers_stale_ones(app_client, H):
    client, app = app_client
    from datetime import timedelta

    from acp.core.utils import utcnow
    from acp.db.models import Task
    from acp.worker.__main__ import recover_stale, run_queued

    container = app.state.container
    tool = mk_tool(client, H(), "mock_echo")
    agent = mk_agent(client, H(), "a", [tool["id"]])
    task = mk_task(client, H(), "echo something", agent_id=agent["id"])
    r = client.post(f"/api/v1/tasks/{task['id']}/execute?mode=async", headers=H())
    assert r.json()["queued"] is True and r.json()["status"] == "created"
    assert run_queued(container) == 1
    done = client.get(f"/api/v1/tasks/{task['id']}", headers=H()).json()
    assert done["status"] == "completed" and done["queued"] is False

    # A task left 'executing' by a crashed process is picked up again.
    t2 = mk_task(client, H(), "echo something else", agent_id=agent["id"])
    with container.session() as s:
        row = s.get(Task, t2["id"])
        plan = s.get(Task, task["id"]).plan
        row.plan, row.agent_id, row.status = plan, agent["id"], "executing"
        row.heartbeat_at = utcnow() - timedelta(seconds=3600)
        s.commit()
    assert recover_stale(container) == 1
    assert client.get(f"/api/v1/tasks/{t2['id']}", headers=H()).json()["status"] == "completed"
    types = {e["event_type"] for e in client.get(
        f"/api/v1/audit?task_id={t2['id']}", headers=H()).json()["items"]}
    assert "TaskResumed" in types
