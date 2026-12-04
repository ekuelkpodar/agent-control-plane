"""ACP worker.

* relays the transactional outbox to the event bus;
* executes tasks queued with ``POST /tasks/{id}/execute?mode=async``;
* resumes ``executing`` tasks whose heartbeat went stale (crashed API or worker);
* publishes signed audit checkpoints to the configured external sinks;
* applies retention to audit evidence and events.

The worker spans tenants, so it connects as the table-owning database role
(row-level security constrains the API's role, not this one).
Run: python -m acp.worker
"""

from __future__ import annotations

import logging
import time
from datetime import timedelta

from sqlalchemy import delete, select

from acp.core.config import settings
from acp.core.container import AppContainer, build_container
from acp.core.errors import ACPError
from acp.core.utils import utcnow
from acp.db import bind_tenant
from acp.db.models import (
    AuditChainHead,
    AuditPayload,
    AuthFailure,
    Event,
    SamlAssertionSeen,
    Task,
    Tenant,
)
from acp.events import relay_outbox
from acp.governance import spool
from acp.orchestrator import service as orch

log = logging.getLogger(__name__)


def run_queued(container: AppContainer, limit: int = 5) -> int:
    """Claim and execute queued tasks. SKIP LOCKED lets several workers share the queue."""
    done = 0
    for _ in range(limit):
        with container.session() as session:
            task = session.execute(
                select(Task).where(Task.queued_at.is_not(None))
                .order_by(Task.queued_at).limit(1).with_for_update(skip_locked=True)
            ).scalars().first()
            if task is None:
                return done
            bind_tenant(session, task.tenant_id)
            try:
                orch.execute_task(session, container, tenant_id=task.tenant_id,
                                  task_id=task.id, principal=task.created_by or "acp-worker")
            except ACPError as exc:  # e.g. kill switch engaged: leave it un-queued, recorded
                session.rollback()
                task = session.get(Task, task.id)
                task.error = f"worker could not run task: {exc}"
            task.queued_at = None
            session.commit()
            done += 1
    return done


def recover_stale(container: AppContainer) -> int:
    cutoff = utcnow() - timedelta(seconds=container.settings.task_lease_seconds)
    done = 0
    with container.session() as session:
        tasks = session.execute(
            select(Task).where(Task.status == "executing", Task.heartbeat_at < cutoff)
            .with_for_update(skip_locked=True)).scalars().all()
        for task in tasks:
            bind_tenant(session, task.tenant_id)
            try:
                orch.resume_stale_task(session, container, task)
                done += 1
            except ACPError as exc:
                log.warning("could not resume task %s: %s", task.id, exc)
        session.commit()
    return done


def publish_checkpoints(container: AppContainer) -> int:
    cfg = container.settings
    if not (cfg.audit_checkpoint_dir or cfg.audit_checkpoint_webhook_url):
        return 0
    done = 0
    with container.session() as session:
        for tenant_id in session.execute(select(AuditChainHead.tenant_id)).scalars().all():
            bind_tenant(session, tenant_id)
            if container.audit_ledger.publish_checkpoint(
                    session, tenant_id, directory=cfg.audit_checkpoint_dir,
                    webhook_url=cfg.audit_checkpoint_webhook_url):
                done += 1
        session.commit()
    return done


def escalate_approvals(container: AppContainer) -> int:
    """Flag approvals nobody has decided within the escalation threshold, record
    it, and tell the escalation webhook (pager, chat, ticketing)."""
    cfg = container.settings
    if cfg.approval_escalate_after_seconds <= 0:
        return 0
    from acp.governance import approvals as approval_svc

    done = 0
    with container.session() as session:
        for ap in approval_svc.due_for_escalation(session, cfg.approval_escalate_after_seconds):
            bind_tenant(session, ap.tenant_id)
            ap.escalated_at = utcnow()
            ap.escalation_level += 1
            notice = {"approval_id": ap.id, "tenant_id": ap.tenant_id, "task_id": ap.task_id,
                      "risk_level": ap.risk_level, "action_summary": ap.action_summary,
                      "requested_by": ap.requested_by,
                      "requested_at": ap.requested_at.isoformat(),
                      "expires_at": ap.expires_at.isoformat()}
            delivered = None
            if cfg.approval_escalation_webhook_url:
                try:
                    import httpx

                    httpx.post(cfg.approval_escalation_webhook_url, json=notice,
                               timeout=5.0).raise_for_status()
                    delivered = True
                except Exception as exc:
                    log.error("approval escalation webhook failed for %s: %s", ap.id, exc)
                    delivered = False
            container.audit_ledger.append(
                session, tenant_id=ap.tenant_id, task_id=ap.task_id,
                event_type="ApprovalEscalated",
                actor={"type": "worker", "principal": "acp-worker"}, action="approval.escalate",
                inputs={**notice, "webhook_delivered": delivered}, result="escalated")
            done += 1
        session.commit()
    return done


def detect_drift(container: AppContainer) -> int:
    """Compare each active agent's recent behaviour with its baseline and put
    a DriftDetected entry on the ledger (once per window) when it has shifted."""
    from acp.db.models import Agent, AuditEntry
    from acp.governance import drift

    cfg = container.settings
    found = 0
    with container.session() as session:
        agents = session.execute(select(Agent).where(Agent.status == "activated")).scalars().all()
        for agent in agents:
            bind_tenant(session, agent.tenant_id)
            result = drift.assess(session, cfg, agent.tenant_id, agent.id,
                                  window_hours=cfg.drift_window_hours,
                                  baseline_days=cfg.drift_baseline_days)
            if not result["drifted"]:
                continue
            since = utcnow() - timedelta(hours=cfg.drift_window_hours)
            recent = session.execute(
                select(AuditEntry.actor).where(
                    AuditEntry.tenant_id == agent.tenant_id,
                    AuditEntry.event_type == "DriftDetected",
                    AuditEntry.timestamp >= since)).all()
            if any((actor or {}).get("agent_id") == agent.id for (actor,) in recent):
                continue
            container.audit_ledger.append(
                session, tenant_id=agent.tenant_id, event_type="DriftDetected",
                actor={"type": "worker", "principal": "acp-worker", "agent_id": agent.id},
                action="agent.drift",
                inputs={"signals": result["signals"],
                        "tool_use_divergence": result["tool_use_divergence"],
                        "rate_deltas": result["rate_deltas"],
                        "quality_deltas": result["quality_deltas"]},
                result="drifted", context={"agent_version": agent.version})
            from acp.events import record_event

            record_event(session, container.event_bus, tenant_id=agent.tenant_id,
                         event_type="DriftDetected", agent_id=agent.id,
                         payload={"agent_id": agent.id, "signals": result["signals"]})
            found += 1
        session.commit()
    return found


def apply_retention(container: AppContainer) -> dict:
    cfg = container.settings
    out = {"payloads": 0, "events": 0}
    with container.session() as session:
        if cfg.audit_payload_retention_days > 0:
            held = select(Tenant.id).where(Tenant.legal_hold.is_(True))
            cutoff = utcnow() - timedelta(days=cfg.audit_payload_retention_days)
            out["payloads"] = session.execute(
                delete(AuditPayload).where(AuditPayload.created_at < cutoff,
                                           AuditPayload.tenant_id.not_in(held))).rowcount
        # Shared auth-throttle counters older than an hour are of no use.
        session.execute(delete(AuthFailure).where(AuthFailure.window < int(time.time() // 60) - 60))
        # SAML replay cache and pending sign-on requests past their expiry.
        session.execute(delete(SamlAssertionSeen).where(SamlAssertionSeen.expires_at < utcnow()))
        if cfg.event_retention_days > 0:
            cutoff = utcnow() - timedelta(days=cfg.event_retention_days)
            out["events"] = session.execute(
                delete(Event).where(Event.created_at < cutoff)).rowcount
        session.commit()
    return out


def tick(container: AppContainer, state: dict) -> None:
    with container.session() as session:
        n = relay_outbox(session, container.event_bus)
        if n:
            log.info("relayed %d outbox events", n)
    run_queued(container)
    recover_stale(container)
    spool.drain(container)
    n = escalate_approvals(container)
    if n:
        log.info("escalated %d approvals", n)
    now = time.time()
    if now - state.get("checkpoint_at", 0) >= container.settings.audit_checkpoint_interval_seconds:
        state["checkpoint_at"] = now
        n = publish_checkpoints(container)
        if n:
            log.info("published %d audit checkpoints", n)
    interval = container.settings.drift_check_interval_seconds
    if interval > 0 and now - state.get("drift_at", 0) >= interval:
        state["drift_at"] = now
        n = detect_drift(container)
        if n:
            log.warning("behavioural drift detected for %d agent(s)", n)
    if now - state.get("retention_at", 0) >= 3600:
        state["retention_at"] = now
        apply_retention(container)


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    container = build_container(settings, component="worker")
    log.info("acp-worker started")
    state: dict = {}
    while True:
        try:
            tick(container, state)
        except Exception as exc:
            log.warning("worker tick error: %s", exc)
        time.sleep(2.0)


if __name__ == "__main__":
    main()
