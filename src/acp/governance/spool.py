"""Durable fallback for audit records that could not be written.

A denial must never depend on the ledger being writable, and it must never go
unrecorded either. When an audit write fails on a denial path the record is
appended to a local spool file (fsynced), and replayed into the ledger as soon
as a write succeeds: at start-up, after the next successful denial record, and
on every worker tick. Replayed entries keep the original time in their context
and are marked ``spooled``, so the gap is itself visible to an auditor.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import threading

from acp.core.utils import utcnow

log = logging.getLogger(__name__)
_lock = threading.Lock()


def spool_path(settings) -> str:
    directory = settings.audit_spool_dir or os.path.join(tempfile.gettempdir(), "acp-audit-spool")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    return os.path.join(directory, "pending.jsonl")


def write(settings, record: dict) -> bool:
    """Append one record. Returns False if even the spool failed (the caller
    logs at critical level; the request is still denied)."""
    try:
        line = json.dumps({**record, "spooled_at": utcnow().isoformat()}, default=str)
        with _lock, open(spool_path(settings), "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return True
    except Exception as exc:
        log.critical("AUDIT SPOOL WRITE FAILED: %s; record=%s", exc, record)
        return False


def pending(settings) -> int:
    try:
        with open(spool_path(settings), encoding="utf-8") as fh:
            return sum(1 for line in fh if line.strip())
    except FileNotFoundError:
        return 0


def drain(container) -> int:
    """Replay spooled records into the ledger. Records that still cannot be
    written stay in the spool."""
    from acp.db import bind_tenant

    path = spool_path(container.settings)
    with _lock:
        try:
            with open(path, encoding="utf-8") as fh:
                records = [json.loads(line) for line in fh if line.strip()]
        except FileNotFoundError:
            return 0
        if not records:
            return 0
        remaining, done = [], 0
        for rec in records:
            try:
                with container.session() as session:
                    bind_tenant(session, rec["tenant_id"])
                    container.audit_ledger.append(
                        session, tenant_id=rec["tenant_id"], event_type=rec["event_type"],
                        actor=rec.get("actor") or {}, action=rec.get("action", ""),
                        inputs=rec.get("inputs") or {}, result=rec.get("result", "denied"),
                        context={"spooled": True, "occurred_at": rec.get("spooled_at")})
                    session.commit()
                done += 1
            except Exception as exc:
                log.error("could not replay spooled audit record: %s", exc)
                remaining.append(rec)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            for rec in remaining:
                fh.write(json.dumps(rec, default=str) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    if done:
        log.warning("replayed %d spooled audit record(s) into the ledger", done)
    return done


def audit_denial(container, *, tenant_id: str, event_type: str, actor: dict, action: str,
                 inputs: dict, result: str = "denied", event_payload: dict | None = None) -> bool:
    """Record a denial in the ledger; on failure, spool it. Returns True if it
    reached the ledger now."""
    from acp.db import bind_tenant

    record = {"tenant_id": tenant_id, "event_type": event_type, "actor": actor,
              "action": action, "inputs": inputs, "result": result}
    try:
        with container.session() as session:
            bind_tenant(session, tenant_id)
            container.audit_ledger.append(
                session, tenant_id=tenant_id, event_type=event_type, actor=actor,
                action=action, inputs=inputs, result=result)
            if event_payload is not None:
                from acp.events import record_event

                record_event(session, container.event_bus, tenant_id=tenant_id,
                             event_type=event_type, payload=event_payload)
            session.commit()
    except Exception as exc:
        log.error("AUDIT WRITE FAILED for %s on %s: %s; spooling", event_type, action, exc)
        write(container.settings, record)
        return False
    if pending(container.settings):
        drain(container)
    return True
