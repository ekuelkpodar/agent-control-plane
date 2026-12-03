"""Behavioural drift monitoring for agents, computed from the audit ledger.

An agent's recent behaviour is compared with its own baseline:

* which tools it uses (Jensen-Shannon divergence between the two usage
  distributions, 0 = identical, 1 = disjoint);
* how often its calls are denied, need approval, or fail.

A sustained change is a signal to re-validate the agent: a new model version,
a changed prompt, different inputs, or misuse. This is monitoring of observed
behaviour; it does not evaluate output quality.
"""

from __future__ import annotations

import math
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.core.utils import utcnow
from acp.db.models import AuditEntry

_COUNTED = {"ToolInvoked": "invoked", "ToolFailed": "failed", "PermissionDenied": "denied",
            "ApprovalRequested": "approval_requested", "ModelInvoked": "model_calls"}
MAX_ENTRIES = 50_000


def profile(session: Session, tenant_id: str, agent_id: str, start: datetime,
            end: datetime) -> dict:
    rows = session.execute(
        select(AuditEntry.event_type, AuditEntry.actor, AuditEntry.context).where(
            AuditEntry.tenant_id == tenant_id, AuditEntry.timestamp >= start,
            AuditEntry.timestamp < end, AuditEntry.event_type.in_(list(_COUNTED)))
        .order_by(AuditEntry.seq.desc()).limit(MAX_ENTRIES)).all()
    counts = dict.fromkeys(_COUNTED.values(), 0)
    tools: dict[str, int] = {}
    for event_type, actor, context in rows:
        if (actor or {}).get("agent_id") != agent_id:
            continue
        counts[_COUNTED[event_type]] += 1
        if event_type == "ToolInvoked":
            name = (context or {}).get("tool_name") or "unknown"
            tools[name] = tools.get(name, 0) + 1
    attempts = counts["invoked"] + counts["failed"] + counts["denied"] + counts["approval_requested"]
    rate = (lambda n: n / attempts) if attempts else (lambda n: 0.0)
    return {"start": start.isoformat(), "end": end.isoformat(), "attempts": attempts,
            "counts": counts, "tool_use": tools,
            "denial_rate": rate(counts["denied"]), "failure_rate": rate(counts["failed"]),
            "approval_rate": rate(counts["approval_requested"])}


def js_divergence(p: dict[str, int], q: dict[str, int]) -> float:
    """Jensen-Shannon divergence (base 2) between two count distributions."""
    keys = set(p) | set(q)
    sp, sq = sum(p.values()), sum(q.values())
    if not keys or not sp or not sq:
        return 0.0
    out = 0.0
    for k in keys:
        a, b = p.get(k, 0) / sp, q.get(k, 0) / sq
        m = (a + b) / 2
        if a:
            out += 0.5 * a * math.log2(a / m)
        if b:
            out += 0.5 * b * math.log2(b / m)
    return max(0.0, min(1.0, out))


def assess(session: Session, settings, tenant_id: str, agent_id: str, *,
           window_hours: float = 24, baseline_days: float = 7, now: datetime | None = None) -> dict:
    now = now or utcnow()
    window_start = now - timedelta(hours=window_hours)
    current = profile(session, tenant_id, agent_id, window_start, now)
    baseline = profile(session, tenant_id, agent_id,
                       window_start - timedelta(days=baseline_days), window_start)
    enough = (current["attempts"] >= settings.drift_min_events
              and baseline["attempts"] >= settings.drift_min_events)
    jsd = js_divergence(baseline["tool_use"], current["tool_use"])
    deltas = {k: current[k] - baseline[k] for k in ("denial_rate", "failure_rate", "approval_rate")}
    signals = []
    if enough:
        if jsd > settings.drift_jsd_threshold:
            signals.append(f"tool-use distribution shifted (JS divergence {jsd:.2f})")
        new_tools = sorted(set(current["tool_use"]) - set(baseline["tool_use"]))
        if new_tools:
            signals.append(f"tools not used in the baseline: {', '.join(new_tools)}")
        for name, delta in deltas.items():
            if abs(delta) > settings.drift_rate_threshold:
                signals.append(f"{name.replace('_', ' ')} changed by {delta:+.0%}")
    return {"agent_id": agent_id, "sufficient_data": enough, "drifted": bool(signals),
            "signals": signals, "tool_use_divergence": jsd, "rate_deltas": deltas,
            "current": current, "baseline": baseline}
