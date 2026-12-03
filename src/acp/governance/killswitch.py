"""Kill switches: global, per tenant, per agent.

State lives in the database and is read at every admission and every tool
call, so engaging a switch takes effect on all replicas at the next decision.
(The existing per-task switch is ``POST /tasks/{id}/cancel``.)
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from acp.core.errors import NotFound, PolicyDenied
from acp.core.utils import utcnow
from acp.db.models import Agent, SystemFlag, Tenant

GLOBAL_KEY = "global_kill"


def status(session: Session, tenant_id: str) -> dict:
    flag = session.get(SystemFlag, GLOBAL_KEY)
    tenant = session.get(Tenant, tenant_id)
    return {
        "global": bool(flag and flag.value.get("engaged")),
        "global_reason": (flag.value.get("reason") if flag else "") or "",
        "tenant": bool(tenant and tenant.suspended),
        "tenant_reason": (tenant.suspended_reason if tenant else "") or "",
    }


def check(session: Session, tenant_id: str, agent=None) -> None:
    """Raise PolicyDenied if any switch covering this call is engaged."""
    st = status(session, tenant_id)
    if st["global"]:
        raise PolicyDenied(f"global kill switch engaged: {st['global_reason']}")
    if st["tenant"]:
        raise PolicyDenied(f"tenant kill switch engaged: {st['tenant_reason']}")
    if agent is not None and getattr(agent, "suspended", False):
        raise PolicyDenied("agent kill switch engaged: agent is suspended")


def set_global(session: Session, engaged: bool, reason: str, actor: str) -> None:
    flag = session.get(SystemFlag, GLOBAL_KEY)
    value = {"engaged": engaged, "reason": reason}
    if flag is None:
        session.add(SystemFlag(key=GLOBAL_KEY, value=value, updated_by=actor))
    else:
        flag.value = value
        flag.updated_by = actor
        flag.updated_at = utcnow()
    session.flush()


def set_tenant(session: Session, tenant_id: str, engaged: bool, reason: str) -> None:
    tenant = session.get(Tenant, tenant_id)
    if tenant is None:
        tenant = Tenant(id=tenant_id, name=tenant_id)
        session.add(tenant)
    tenant.suspended = engaged
    tenant.suspended_reason = reason if engaged else ""
    session.flush()


def set_agent(session: Session, sealer, tenant_id: str, agent_id: str, engaged: bool) -> Agent:
    agent = session.query(Agent).filter(
        Agent.id == agent_id, Agent.tenant_id == tenant_id).first()
    if agent is None:
        raise NotFound("agent not found")
    agent.suspended = engaged
    sealer.seal_agent(agent)
    session.flush()
    return agent
