"""Shared login throttle, audit spool, strict redaction, approval delegation and
escalation, and exact-call binding for step approvals."""

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from tests.conftest import API_KEY, mk_agent, mk_task, mk_tool


def _financial(client, H, name="mock_book_shipment"):
    tool = mk_tool(client, H(), name, risk_class="high", metadata={"financial": True})
    agent = mk_agent(client, H(), "booker", [tool["id"]])
    return tool, agent


def _invoke(client, headers, tool, agent, args, approval_id=None):
    return client.post(f"/api/v1/tools/{tool['id']}/invoke", headers=headers,
                       json={"agent_id": agent["id"], "args": args, "approval_id": approval_id})


def _approval_id(r):
    assert r.status_code == 202, r.text
    return r.json().get("approval_id") or r.json()["detail"]["approval_id"]


# ---------------------------------------------------------------- shared throttle

def test_failed_logins_are_counted_across_replicas(tmp_path):
    """Two app instances on one database stand in for two replicas."""
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache

    reset_db_cache()
    cfg = dict(database_url=f"sqlite:///{tmp_path}/t.db", api_key=API_KEY,
               auth_max_failures_per_minute=4)
    a = TestClient(create_app(Settings(**cfg)))
    b = TestClient(create_app(Settings(**cfg)))
    bad = {"Authorization": "Bearer nope", "X-Tenant-ID": "t"}
    for _ in range(2):
        assert a.get("/api/v1/agents", headers=bad).status_code == 401
        assert b.get("/api/v1/agents", headers=bad).status_code == 401
    # Neither replica saw four failures itself; together they did.
    assert a.get("/api/v1/agents", headers=bad).status_code == 429
    assert b.get("/api/v1/agents", headers=bad).status_code == 429


def test_memory_backend_is_still_available(tmp_path):
    from acp.core.config import Settings
    from acp.identity import FailureThrottle, build_throttle

    assert isinstance(build_throttle(Settings(auth_throttle_backend="memory"), None),
                      FailureThrottle)


# ---------------------------------------------------------------- audit spool

def test_denial_is_spooled_when_ledger_is_unwritable_then_replayed(app_client, H, tmp_path,
                                                                   monkeypatch):
    client, app = app_client
    container = app.state.container
    container.settings.audit_spool_dir = str(tmp_path / "spool")
    from acp.governance import spool

    viewer = H(role="viewer")
    real_append = container.audit_ledger.append

    def broken(*a, **kw):
        raise RuntimeError("database is read-only")

    monkeypatch.setattr(container.audit_ledger, "append", broken)
    r = client.post("/api/v1/tools", headers=viewer, json={"name": "mock_echo"})
    assert r.status_code == 403  # denied regardless
    assert spool.pending(container.settings) == 1

    monkeypatch.setattr(container.audit_ledger, "append", real_append)
    assert spool.drain(container) == 1 and spool.pending(container.settings) == 0
    items = client.get("/api/v1/audit?event_type=PermissionDenied", headers=H()).json()["items"]
    replayed = [e for e in items if (e.get("context") or {}).get("spooled")]
    assert len(replayed) == 1 and replayed[0]["action"] == "tools.create"
    assert client.get("/api/v1/audit/verify", headers=H()).json()["ok"] is True


def test_spool_drains_itself_after_the_next_successful_denial(app_client, H, tmp_path,
                                                              monkeypatch):
    client, app = app_client
    container = app.state.container
    container.settings.audit_spool_dir = str(tmp_path / "spool")
    from acp.governance import spool

    spool.write(container.settings, {
        "tenant_id": "tenant-a", "event_type": "PermissionDenied",
        "actor": {"principal": "x"}, "action": "tools.create", "inputs": {}, "result": "denied"})
    assert client.post("/api/v1/tools", headers=H(role="viewer"),
                       json={"name": "mock_echo"}).status_code == 403
    assert spool.pending(container.settings) == 0


# ---------------------------------------------------------------- redaction

@pytest.fixture()
def redaction():
    from acp.core import utils

    yield utils
    utils.configure_redaction()


def test_strict_mode_keeps_only_allow_listed_keys_in_plaintext_sinks(redaction):
    redaction.configure_redaction(strict=True, public_keys="carrier")
    payload = {"task_id": "t-1", "status": "ok", "carrier": "ACME",
               "note": "call Jane Doe on her mobile", "nested": {"amount": 5, "memo": "x"}}
    out = redaction.redact(payload, plaintext_sink=True)
    assert out["task_id"] == "t-1" and out["status"] == "ok" and out["carrier"] == "ACME"
    assert out["note"]["__redacted__"] and "Jane" not in str(out)
    assert out["nested"]["amount"] == 5 and out["nested"]["memo"]["__redacted__"]
    # The encrypted evidence store keeps content (pattern-redacted only).
    assert redaction.redact(payload)["note"] == "call Jane Doe on her mobile"


def test_opt_in_patterns_and_detector_hook(redaction):
    redaction.configure_redaction(extra_patterns="email,phone",
                                  detector="tests.security.test_operational_hardening:_detector")
    out = redaction.redact({"text": "mail jane@example.com or +44 20 7946 0958, patient Jane Doe"})
    assert "jane@example.com" not in out["text"] and "7946" not in out["text"]
    assert "Jane Doe" not in out["text"] and "<PERSON>" in out["text"]


def _detector(text: str) -> str:
    return text.replace("Jane Doe", "<PERSON>")


def test_events_use_strict_redaction_when_enabled(tmp_path, redaction):
    from acp.api.app import create_app
    from acp.core.config import Settings
    from acp.db import reset_db_cache
    from acp.db.models import Event

    reset_db_cache()
    app = create_app(Settings(database_url=f"sqlite:///{tmp_path}/t.db", api_key=API_KEY,
                              redaction_strict=True))
    client = TestClient(app)
    h = {"Authorization": f"Bearer {API_KEY}", "X-Tenant-ID": "t"}
    mk_task(client, h, "ship the parcel for John Smith, 12 Baker Street")
    with app.state.container.session() as s:
        blob = str([e.payload for e in s.execute(select(Event)).scalars().all()])
    assert "John Smith" not in blob and "Baker Street" not in blob


# ---------------------------------------------------------------- approval delegation

def test_delegate_can_decide_on_behalf_of_an_approver(app_client, H):
    client, _ = app_client
    tool, agent = _financial(client, H)
    ap = _approval_id(_invoke(client, H(), tool, agent, {"price": 1}))
    approver = H(role="approver", principal="ann")
    deputy = H(role="agent_operator", principal="dev")

    # Without a delegation the operator has no authority.
    r = client.post(f"/api/v1/approvals/{ap}/approve", headers=deputy, json={})
    assert r.status_code == 403 and "no approval authority" in r.text

    r = client.post("/api/v1/approvals/delegations", headers=approver,
                    json={"delegate": "dev", "expires_in_hours": 8, "reason": "leave"})
    assert r.status_code == 201, r.text
    r = client.post(f"/api/v1/approvals/{ap}/approve", headers=deputy, json={})
    assert r.status_code == 200, r.text
    d = r.json()["decisions"][0]
    assert d["principal"] == "dev" and d["on_behalf_of"] == "ann"
    events = client.get("/api/v1/audit?event_type=ApprovalGranted", headers=H()).json()["items"]
    assert events[0]["actor"]["principal"] == "dev"
    assert client.get("/api/v1/audit?event_type=ApprovalAuthorityDelegated",
                      headers=H()).json()["items"]


def test_delegation_cannot_be_used_to_approve_ones_own_request_or_vote_twice(app_client, H):
    client, app = app_client
    app.state.container.settings.approvals_required_by_risk = "critical:2,high:2"
    tool, agent = _financial(client, H)
    admin = H()  # tenant_admin@tenant-a is the requester and has approval authority
    ap = _approval_id(_invoke(client, admin, tool, agent, {"price": 1}))

    # The requester delegates to a colleague: still the requester's authority.
    client.post("/api/v1/approvals/delegations", headers=admin,
                json={"delegate": "dev", "expires_in_hours": 1})
    r = client.post(f"/api/v1/approvals/{ap}/approve",
                    headers=H(role="agent_operator", principal="dev"), json={})
    assert r.status_code == 403

    # An approver and their own delegate count as one vote.
    ann = H(role="approver", principal="ann")
    client.post("/api/v1/approvals/delegations", headers=ann,
                json={"delegate": "bob", "expires_in_hours": 1})
    assert client.post(f"/api/v1/approvals/{ap}/approve", headers=ann, json={}).status_code == 200
    r = client.post(f"/api/v1/approvals/{ap}/approve",
                    headers=H(role="agent_operator", principal="bob"), json={})
    assert r.status_code == 403
    assert client.get(f"/api/v1/approvals/{ap}", headers=admin).json()["status"] == "requested"


def test_delegation_limits_expiry_risk_and_revocation(app_client, H):
    client, app = app_client
    ann = H(role="approver", principal="ann")
    # Only someone with authority may delegate; never to themselves; bounded lifetime.
    assert client.post("/api/v1/approvals/delegations", headers=H(role="agent_operator"),
                       json={"delegate": "x"}).status_code == 403
    assert client.post("/api/v1/approvals/delegations", headers=ann,
                       json={"delegate": "ann"}).status_code == 403
    assert client.post("/api/v1/approvals/delegations", headers=ann,
                       json={"delegate": "dev", "expires_in_hours": 24 * 90}).status_code == 400

    tool, agent = _financial(client, H)
    ap = _approval_id(_invoke(client, H(), tool, agent, {"price": 1}))
    risk = client.get(f"/api/v1/approvals/{ap}", headers=H()).json()["risk_level"]
    assert risk in ("high", "critical")
    dev = H(role="agent_operator", principal="dev")
    low = client.post("/api/v1/approvals/delegations", headers=ann,
                      json={"delegate": "dev", "max_risk_level": "low"}).json()
    assert client.post(f"/api/v1/approvals/{ap}/approve", headers=dev, json={}).status_code == 403

    full = client.post("/api/v1/approvals/delegations", headers=ann,
                       json={"delegate": "dev"}).json()
    assert client.delete(f"/api/v1/approvals/delegations/{full['id']}",
                         headers=ann).json()["revoked_at"]
    assert client.post(f"/api/v1/approvals/{ap}/approve", headers=dev, json={}).status_code == 403

    # Expired delegations are dead.
    from acp.core.utils import utcnow
    from acp.db.models import ApprovalDelegation

    again = client.post("/api/v1/approvals/delegations", headers=ann, json={"delegate": "dev"}).json()
    with app.state.container.session() as s:
        row = s.get(ApprovalDelegation, again["id"])
        row.expires_at = utcnow() - timedelta(seconds=1)
        s.commit()
    assert client.post(f"/api/v1/approvals/{ap}/approve", headers=dev, json={}).status_code == 403
    assert low["max_risk_level"] == "low"


# ---------------------------------------------------------------- escalation

def test_worker_escalates_stale_approvals_once(app_client, H, monkeypatch):
    client, app = app_client
    container = app.state.container
    tool, agent = _financial(client, H)
    ap = _approval_id(_invoke(client, H(), tool, agent, {"price": 1}))
    from acp.worker.__main__ import escalate_approvals

    assert escalate_approvals(container) == 0  # disabled by default
    container.settings.approval_escalate_after_seconds = 60
    assert escalate_approvals(container) == 0  # not old enough

    from acp.core.utils import utcnow
    from acp.db.models import Approval

    with container.session() as s:
        s.get(Approval, ap).requested_at = utcnow() - timedelta(seconds=120)
        s.commit()
    sent = []
    container.settings.approval_escalation_webhook_url = "http://pager.test/hook"

    class _Resp:
        def raise_for_status(self):
            return None

    import httpx

    monkeypatch.setattr(httpx, "post", lambda url, json, timeout: sent.append((url, json)) or _Resp())
    assert escalate_approvals(container) == 1
    assert escalate_approvals(container) == 0  # once
    assert sent[0][0] == "http://pager.test/hook" and sent[0][1]["approval_id"] == ap
    got = client.get("/api/v1/approvals?escalated=true", headers=H()).json()["items"]
    assert [a["id"] for a in got] == [ap] and got[0]["escalation_level"] == 1
    ev = client.get("/api/v1/audit?event_type=ApprovalEscalated", headers=H()).json()["items"]
    assert len(ev) == 1


# ---------------------------------------------------------------- step approval binding

def test_step_level_approval_covers_only_the_exact_call(app_client, H):
    """A mid-run approval for one call must not cover the same tool with other
    arguments."""
    client, app = app_client
    from acp.governance import approvals as approval_svc
    from acp.orchestrator import service as orch

    tool, agent = _financial(client, H)
    container = app.state.container
    approved = orch.tool_action(tool["id"], agent["id"], {"price": 1})
    coverage = {"id": "ap-1", "status": "approved", "tool_ids": [tool["id"]],
                "bound_call_hash": approval_svc.action_hash(approved)}
    from acp.core.errors import ApprovalRequired
    from acp.db import bind_tenant

    def call(args):
        with container.session() as s:
            bind_tenant(s, "tenant-a")
            try:
                token = orch.mint_delegation(
                    s, container, tenant_id="tenant-a", subject="tenant_admin@tenant-a",
                    agent_id=agent["id"], task_id=None, scope_tools=[tool["id"]])["token"]
                return orch.authorize_tool_call(
                    s, container, tenant_id="tenant-a", principal="tenant_admin@tenant-a",
                    tool_id=tool["id"], agent_id=agent["id"], args=args, task_id=None,
                    delegation_token=token, plan_approval=dict(coverage))
            finally:
                s.commit()

    assert call({"price": 1}) is not None            # the approved call runs
    with pytest.raises(ApprovalRequired):
        call({"price": 999999})                       # same tool, other arguments: not covered
