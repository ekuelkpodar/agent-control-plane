"""Behavioural drift monitoring for agents, computed from the audit ledger.

An agent's recent behaviour is compared with its own baseline:

* which tools it uses (Jensen-Shannon divergence between the two usage
  distributions, 0 = identical, 1 = disjoint);
* how often its calls are denied, need approval, or fail.

* how good its output is, from quality scores recorded against it.

A sustained change is a signal to re-validate the agent: a new model version,
a changed prompt, different inputs, or misuse.

Output quality is monitored, not measured, here: the control plane does not
judge an agent's output. Scores come from whatever does (human review, an
evaluator model, a regression suite, downstream outcomes) through
``record_quality``; each is a number from 0 to 1 where higher is better. They
are ledger entries, so the history cannot be quietly rewritten.
"""

from __future__ import annotations

import math
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.core.utils import utcnow
from acp.db.models import AuditEntry

QUALITY_EVENT = "OutputQualityScored"
_COUNTED = {"ToolInvoked": "invoked", "ToolFailed": "failed", "PermissionDenied": "denied",
            "ApprovalRequested": "approval_requested", "ModelInvoked": "model_calls"}
MAX_ENTRIES = 50_000


def profile(session: Session, tenant_id: str, agent_id: str, start: datetime,
            end: datetime) -> dict:
    rows = session.execute(
        select(AuditEntry.event_type, AuditEntry.actor, AuditEntry.context).where(
            AuditEntry.tenant_id == tenant_id, AuditEntry.timestamp >= start,
            AuditEntry.timestamp < end,
            AuditEntry.event_type.in_([*_COUNTED, QUALITY_EVENT]))
        .order_by(AuditEntry.seq.desc()).limit(MAX_ENTRIES)).all()
    counts = dict.fromkeys(_COUNTED.values(), 0)
    tools: dict[str, int] = {}
    scores: dict[str, list[float]] = {}
    for event_type, actor, context in rows:
        if (actor or {}).get("agent_id") != agent_id:
            continue
        if event_type == QUALITY_EVENT:
            score = (context or {}).get("score")
            if isinstance(score, (int, float)):
                scores.setdefault((context or {}).get("metric") or "quality", []).append(score)
            continue
        counts[_COUNTED[event_type]] += 1
        if event_type == "ToolInvoked":
            name = (context or {}).get("tool_name") or "unknown"
            tools[name] = tools.get(name, 0) + 1
    attempts = counts["invoked"] + counts["failed"] + counts["denied"] + counts["approval_requested"]
    rate = (lambda n: n / attempts) if attempts else (lambda n: 0.0)
    return {"start": start.isoformat(), "end": end.isoformat(), "attempts": attempts,
            "counts": counts, "tool_use": tools,
            "quality": {m: {"samples": len(v), "mean": sum(v) / len(v)}
                        for m, v in sorted(scores.items())},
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
    # Quality has its own sample floor: scores are far rarer than tool calls.
    quality_deltas: dict[str, float] = {}
    floor = settings.drift_quality_min_samples
    for metric, now_q in current["quality"].items():
        before = baseline["quality"].get(metric)
        if not before or now_q["samples"] < floor or before["samples"] < floor:
            continue
        quality_deltas[metric] = now_q["mean"] - before["mean"]
        if quality_deltas[metric] < -settings.drift_quality_threshold:
            signals.append(f"output quality ({metric}) fell from {before['mean']:.2f} "
                           f"to {now_q['mean']:.2f}")
    return {"agent_id": agent_id, "sufficient_data": enough or bool(quality_deltas),
            "drifted": bool(signals),
            "signals": signals, "tool_use_divergence": jsd, "rate_deltas": deltas,
            "quality_deltas": quality_deltas,
            "current": current, "baseline": baseline}


def record_quality(ledger, session: Session, *, tenant_id: str, agent_id: str, actor: dict,
                   metric: str, score: float, source: str = "", task_id: str | None = None,
                   model_id: str = "", evidence: str = "") -> dict:
    """Put one quality score for an agent's output on the ledger."""
    if isinstance(score, bool) or not isinstance(score, (int, float)) \
            or not math.isfinite(score) or not 0.0 <= score <= 1.0:
        raise ValueError("score must be a number from 0 to 1 (higher is better)")
    metric = (metric or "").strip()
    if not metric or len(metric) > 64:
        raise ValueError("metric must be a name of 1 to 64 characters")
    context = {"metric": metric, "score": float(score), "source": source[:64],
               "model_id": model_id[:128]}
    ledger.append(session, tenant_id=tenant_id, task_id=task_id, event_type=QUALITY_EVENT,
                  actor={**actor, "agent_id": agent_id}, action="agent.quality",
                  inputs={"evidence": evidence[:2000]}, result="ok", context=context)
    return {"agent_id": agent_id, **context, "task_id": task_id}
