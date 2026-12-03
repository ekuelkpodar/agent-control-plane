"""Fault injection: each dependency fails at the moment it is needed.

The property under test is the same every time: when the control plane cannot
decide, cannot authorise or cannot record, the action does not happen.
"""

import pytest

from acp.db.models import AuditEntry, Outbox
from tests.conftest import mk_agent, mk_task, mk_tool


class Boom(RuntimeError):
    pass


def _raise(*a, **kw):
    raise Boom("injected fault")


@pytest.fixture()
def rig(app_client, H):
    """A ready agent and tool, a counter of real tool executions, and helpers."""
    c, app = app_client
    container = app.state.container
    tool = mk_tool(c, H(), "mock_get_quote")
    agent = mk_agent(c, H(), "a1", [tool["id"]])
    calls = {"n": 0}
    real_invoke = container.tool_executor.invoke

    def counting(*a, **kw):
        calls["n"] += 1
        return real_invoke(*a, **kw)

    container.tool_executor.invoke = counting

    def run():
        task = mk_task(c, H(), "get a quote", {"args": {}}, agent_id=agent["id"])
        r = c.post(f"/api/v1/tasks/{task['id']}/execute", headers=H())
        return task["id"], r

    def events(task_id=None):
        with container.session() as s:
            q = s.query(AuditEntry.event_type)
            if task_id:
                q = q.filter(AuditEntry.task_id == task_id)
            return [e for (e,) in q.all()]

    return c, container, calls, run, events


def _status(c, H, task_id):
    return c.get(f"/api/v1/tasks/{task_id}", headers=H()).json()


def test_baseline_task_completes(rig, H):
    c, _, calls, run, _ = rig
    task_id, r = run()
    assert r.status_code == 200 and _status(c, H, task_id)["status"] == "completed"
    assert calls["n"] == 1


def test_policy_engine_failure_denies(rig, H, monkeypatch):
    c, container, calls, run, events = rig
    monkeypatch.setattr(container.policy_engine, "evaluate", _raise)
    task_id, r = run()
    assert calls["n"] == 0, "a tool ran without a policy decision"
    assert _status(c, H, task_id)["status"] != "completed"
    assert r.status_code >= 400 or r.json().get("status") != "completed"


def test_risk_engine_failure_denies(rig, H, monkeypatch):
    c, container, calls, run, _ = rig
    monkeypatch.setattr(container.risk_engine, "assess", _raise)
    task_id, r = run()
    assert calls["n"] == 0
    assert _status(c, H, task_id)["status"] != "completed"


def test_secret_broker_failure_denies_and_is_recorded(rig, H, monkeypatch):
    c, container, calls, run, events = rig
    monkeypatch.setattr(container.secret_broker, "issue", _raise)
    task_id, _ = run()
    assert calls["n"] == 0
    body = _status(c, H, task_id)
    assert body["status"] == "failed" and "fail closed" in body["error"]
    assert "ToolFailed" in events(task_id)


def test_delegation_issuer_failure_denies(rig, H, monkeypatch):
    c, container, calls, run, _ = rig
    monkeypatch.setattr(container.delegation_issuer, "issue", _raise)
    task_id, _ = run()
    assert calls["n"] == 0
    assert _status(c, H, task_id)["status"] != "completed"


def test_seal_verification_failure_denies(rig, H, monkeypatch):
    c, container, calls, run, _ = rig
    monkeypatch.setattr(container.sealer, "tool_ok", _raise)
    task_id, _ = run()
    assert calls["n"] == 0
    assert _status(c, H, task_id)["status"] != "completed"


def test_tool_crash_fails_the_task_and_releases_the_credential(rig, H, monkeypatch):
    c, container, calls, run, events = rig
    revoked = []
    real_revoke = container.secret_broker.revoke
    monkeypatch.setattr(container.secret_broker, "revoke",
                        lambda lease: (revoked.append(lease), real_revoke(lease))[1])
    monkeypatch.setattr(container.tool_executor, "invoke", _raise)
    task_id, _ = run()
    assert _status(c, H, task_id)["status"] == "failed"
    failures = events(task_id).count("ToolFailed")
    # every attempt (the step is retried) is recorded and gives its credential back
    assert failures >= 1 and len(revoked) == failures


def test_ledger_failure_before_the_call_means_no_call(rig, H, monkeypatch):
    """If the decision cannot be written down, the action it authorises does not run."""
    c, container, calls, run, _ = rig
    task = mk_task(c, H(), "get a quote", {"args": {}})
    task_id = task["id"]
    monkeypatch.setattr(container.audit_ledger, "append", _raise)
    r = c.post(f"/api/v1/tasks/{task_id}/execute", headers=H())
    assert r.status_code >= 400
    assert calls["n"] == 0, "a tool ran although nothing could be recorded"
    monkeypatch.undo()
    assert _status(c, H, task_id)["status"] != "completed"


def test_signer_failure_means_no_call(rig, H, monkeypatch):
    """The signing key (for example Vault Transit) is unreachable."""
    c, container, calls, run, _ = rig
    task = mk_task(c, H(), "get a quote", {"args": {}})
    task_id = task["id"]
    monkeypatch.setattr(container.audit_ledger._signer, "sign", _raise)
    r = c.post(f"/api/v1/tasks/{task_id}/execute", headers=H())
    assert r.status_code >= 400
    assert calls["n"] == 0
    monkeypatch.undo()
    assert _status(c, H, task_id)["status"] != "completed"
    # and the chain is intact once the signer is back
    assert c.get("/api/v1/audit/verify", headers=H()).json()["ok"] is True


def test_ledger_failure_after_the_call_does_not_report_success(rig, H, monkeypatch):
    c, container, calls, run, _ = rig
    real_append = container.audit_ledger.append

    def fail_on_result(*a, **kw):
        if kw.get("event_type") in ("ToolInvoked", "ToolSucceeded", "TaskCompleted"):
            raise Boom("ledger lost after the tool ran")
        return real_append(*a, **kw)

    monkeypatch.setattr(container.audit_ledger, "append", fail_on_result)
    task_id, r = run()
    monkeypatch.undo()
    assert _status(c, H, task_id)["status"] != "completed", \
        "a task was reported complete without its audit record"


def test_event_bus_outage_does_not_lose_events(rig, H, monkeypatch):
    from acp.events import relay_outbox

    c, container, calls, run, _ = rig
    monkeypatch.setattr(container.event_bus, "publish", _raise)
    task_id, r = run()
    # Governance does not depend on the bus: the task still completes...
    assert _status(c, H, task_id)["status"] == "completed"
    with container.session() as s:
        relay_outbox(s, container.event_bus)
        pending = s.query(Outbox).filter(Outbox.published_at.is_(None)).count()
    assert pending > 0, "events were marked published while the bus was down"
    monkeypatch.undo()
    with container.session() as s:
        relay_outbox(s, container.event_bus)
        assert s.query(Outbox).filter(Outbox.published_at.is_(None)).count() == 0


def test_database_failure_mid_request_is_an_error_not_a_success(rig, H, monkeypatch):
    c, container, calls, run, _ = rig
    task = mk_task(c, H(), "get a quote", {"args": {}})
    from sqlalchemy.orm import Session

    real_flush = Session.flush
    state = {"n": 0}

    def flaky(self, *a, **kw):
        state["n"] += 1
        if state["n"] == 3:
            from sqlalchemy.exc import OperationalError

            raise OperationalError("flush", {}, Boom("connection lost"))
        return real_flush(self, *a, **kw)

    monkeypatch.setattr(Session, "flush", flaky)
    r = c.post(f"/api/v1/tasks/{task['id']}/execute", headers=H())
    monkeypatch.undo()
    assert r.status_code >= 500
    assert _status(c, H, task["id"])["status"] != "completed"
    assert c.get("/api/v1/audit/verify", headers=H()).json()["ok"] is True
