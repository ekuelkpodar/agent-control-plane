"""Agent registry: CRUD + explicit lifecycle state machine.

Capability change => new version (re-approval of grants). DELETE => deprecate.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.core.errors import InvalidTransition, NotFound, PolicyDenied
from acp.core.utils import new_id, utcnow
from acp.db.models import Agent, AgentLifecycleEvent
from acp.state import AGENT_LIFECYCLE, transition

# POST /agents -> "created"; activate walks the happy path to "activated".
ACTIVATE_PATH = ["registered", "validated", "deployed", "tested", "activated"]


def create_agent(session: Session, *, tenant_id: str, name: str, description: str = "",
                 capabilities: list | None = None, model_config: dict | None = None,
                 tool_ids: list | None = None, system_instructions: str = "",
                 actor: str = "", governance: dict | None = None, sealer=None,
                 max_risk_level: str = "high") -> Agent:
    gov = {"validation_status": "pending", **(governance or {})}
    gov["validation_status"] = "pending"  # never self-declared at creation
    row = Agent(
        id=new_id(), tenant_id=tenant_id, name=name, description=description, version=1,
        status="created", capabilities=capabilities or [], model_config=model_config or {},
        tool_ids=tool_ids or [], system_instructions=system_instructions,
        governance=gov, created_by=actor, max_risk_level=max_risk_level,
    )
    session.add(row)
    _record(session, tenant_id, row.id, "created", "created", actor)
    _seal(row, sealer)
    session.flush()
    return row


def _seal(row: Agent, sealer) -> None:
    if sealer is not None:
        sealer.seal_agent(row)


def validate_agent(session: Session, *, tenant_id: str, agent_id: str, actor: str,
                   note: str = "", sealer=None) -> Agent:
    """Second-person validation of the current agent version (model-risk gate).
    The creator cannot validate their own agent."""
    row = get_agent(session, tenant_id, agent_id)
    if row.created_by and row.created_by == actor:
        raise PolicyDenied("separation of duties: an agent cannot be validated by its creator")
    row.governance = {**(row.governance or {}), "validation_status": "validated",
                      "validated_by": actor, "validated_at": utcnow().isoformat(),
                      "validated_version": row.version, "validation_note": note}
    row.updated_at = utcnow()
    _seal(row, sealer)
    session.flush()
    return row


def is_validated(row: Agent) -> bool:
    gov = row.governance or {}
    return gov.get("validation_status") == "validated" and gov.get("validated_version") == row.version


def get_agent(session: Session, tenant_id: str, agent_id: str) -> Agent:
    row = session.execute(
        select(Agent).where(Agent.id == agent_id, Agent.tenant_id == tenant_id)
    ).scalars().first()
    if row is None:
        raise NotFound("agent not found")
    return row


def list_agents(session: Session, tenant_id: str) -> list[Agent]:
    return list(session.execute(
        select(Agent).where(Agent.tenant_id == tenant_id).order_by(Agent.created_at)
    ).scalars().all())


def transition_agent(session: Session, *, tenant_id: str, agent_id: str, to_status: str,
                     actor: str = "", sealer=None) -> Agent:
    row = get_agent(session, tenant_id, agent_id)
    transition(AGENT_LIFECYCLE, row.status, to_status, what="agent lifecycle")
    _record(session, tenant_id, row.id, row.status, to_status, actor)
    row.status = to_status
    row.updated_at = utcnow()
    _seal(row, sealer)
    session.flush()
    return row


def activate(session: Session, *, tenant_id: str, agent_id: str, actor: str = "",
             require_validation: bool = False, sealer=None) -> Agent:
    """Walk CREATE..->ACTIVATE along the validated path."""
    row = get_agent(session, tenant_id, agent_id)
    if require_validation and not is_validated(row):
        raise PolicyDenied(
            f"agent version {row.version} has not been validated by a second person "
            "(POST /agents/{id}/validate)")
    for target in ACTIVATE_PATH:
        if row.status == target:
            continue
        try:
            transition(AGENT_LIFECYCLE, row.status, target, what="agent lifecycle")
        except InvalidTransition:
            # already beyond this step (e.g. re-activating an active agent)
            continue
        _record(session, tenant_id, row.id, row.status, target, actor)
        row.status = target
    row.updated_at = utcnow()
    _seal(row, sealer)
    session.flush()
    return row


def update_agent(session: Session, *, tenant_id: str, agent_id: str, actor: str = "",
                 sealer=None, **fields) -> Agent:
    """Capability/tool change => new version (grants must be re-approved)."""
    row = get_agent(session, tenant_id, agent_id)
    version_bump = False
    for key in ("capabilities", "tool_ids", "model_config", "max_risk_level"):
        if fields.get(key) is not None and fields[key] != getattr(row, key):
            version_bump = True
    governance = fields.pop("governance", None)
    for key, value in fields.items():
        if key in _UPDATABLE and value is not None:
            setattr(row, key, value)
    if governance:
        # Inventory metadata only; validation fields change via validate_agent.
        keep = {k: v for k, v in (row.governance or {}).items() if k.startswith("validat")}
        row.governance = {**{k: v for k, v in governance.items() if not k.startswith("validat")},
                          **keep}
    if version_bump:
        row.version += 1
        row.governance = {**(row.governance or {}), "validation_status": "pending"}
        # A changed version re-enters validation: it is no longer activated.
        if row.status in ("activated", "monitoring", "evaluating"):
            _record(session, tenant_id, row.id, row.status, "versioned", actor)
            row.status = "versioned"
    row.updated_at = utcnow()
    _seal(row, sealer)
    session.flush()
    return row


_UPDATABLE = {"name", "description", "capabilities", "model_config", "tool_ids",
              "system_instructions", "max_risk_level"}


def deprecate(session: Session, *, tenant_id: str, agent_id: str, actor: str = "",
              sealer=None) -> None:
    row = get_agent(session, tenant_id, agent_id)
    if row.status != "deprecated":
        try:
            transition(AGENT_LIFECYCLE, row.status, "deprecated", what="agent lifecycle")
        except InvalidTransition:
            transition(AGENT_LIFECYCLE, row.status, "revoked", what="agent lifecycle")
            _record(session, tenant_id, row.id, row.status, "revoked", actor)
            row.status = "revoked"
            _seal(row, sealer)
            session.flush()
            return
        _record(session, tenant_id, row.id, row.status, "deprecated", actor)
        row.status = "deprecated"
        _seal(row, sealer)
        session.flush()


def _record(session: Session, tenant_id: str, agent_id: str, from_s: str, to_s: str, actor: str) -> None:
    session.add(AgentLifecycleEvent(
        id=new_id(), tenant_id=tenant_id, agent_id=agent_id,
        from_status=from_s, to_status=to_s, actor=actor,
    ))


def to_dict(row: Agent) -> dict:
    return {
        "id": row.id, "tenant_id": row.tenant_id, "name": row.name,
        "description": row.description, "version": row.version, "status": row.status,
        "capabilities": row.capabilities, "model_config": row.model_config,
        "tool_ids": row.tool_ids, "max_risk_level": row.max_risk_level,
        "governance": row.governance or {}, "suspended": bool(row.suspended),
        "created_by": row.created_by, "created_at": row.created_at.isoformat(),
    }
