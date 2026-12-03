"""Agent registry endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from acp.agents import registry
from acp.api.deps import get_container, get_session, require
from acp.api.routers._common import audit_admin, http_error
from acp.api.schemas import AgentActivate, AgentCreate, AgentUpdate, AgentValidate
from acp.core.container import AppContainer
from acp.core.tenant import TenantContext
from acp.governance import model_inventory

router = APIRouter(prefix="/agents", tags=["agents"])


@router.post("", status_code=201)
def create_agent(body: AgentCreate, session: Session = Depends(get_session),
                 tenant: TenantContext = Depends(require("agents.create")),
                 container: AppContainer = Depends(get_container)):
    try:
        row = registry.create_agent(
            session, tenant_id=tenant.tenant_id, name=body.name,
            description=body.description, capabilities=body.capabilities,
            model_config=body.model_config_, tool_ids=body.tool_ids,
            system_instructions=body.system_instructions, actor=tenant.principal,
            governance=body.governance, sealer=container.sealer,
            max_risk_level=body.max_risk_level)
        audit_admin(container, session, tenant, event_type="AgentRegistered",
                    action="agent.create",
                    inputs={"agent_id": row.id, "name": row.name, "tool_ids": row.tool_ids,
                            "capabilities": row.capabilities, "model_config": row.model_config,
                            "max_risk_level": row.max_risk_level})
        session.commit()
        return registry.to_dict(row)
    except Exception as exc:
        raise http_error(exc) from exc


@router.get("")
def list_agents(session: Session = Depends(get_session),
                tenant: TenantContext = Depends(require("agents.read"))):
    return {"items": [registry.to_dict(a) for a in registry.list_agents(session, tenant.tenant_id)]}


@router.get("/{agent_id}")
def get_agent(agent_id: str, session: Session = Depends(get_session),
              tenant: TenantContext = Depends(require("agents.read"))):
    try:
        return registry.to_dict(registry.get_agent(session, tenant.tenant_id, agent_id))
    except Exception as exc:
        raise http_error(exc) from exc


@router.put("/{agent_id}")
def update_agent(agent_id: str, body: AgentUpdate, session: Session = Depends(get_session),
                 tenant: TenantContext = Depends(require("agents.update")),
                 container: AppContainer = Depends(get_container)):
    try:
        fields = body.model_dump()
        if "model_config_" in fields:  # map alias back to the registry kwarg
            fields["model_config"] = fields.pop("model_config_")
        row = registry.update_agent(session, tenant_id=tenant.tenant_id, agent_id=agent_id,
                                    actor=tenant.principal, sealer=container.sealer, **fields)
        audit_admin(container, session, tenant, event_type="AgentUpdated", action="agent.update",
                    inputs={"agent_id": row.id, "version": row.version,
                            "changes": {k: v for k, v in fields.items() if v is not None}})
        session.commit()
        return registry.to_dict(row)
    except Exception as exc:
        raise http_error(exc) from exc


@router.delete("/{agent_id}", status_code=204)
def delete_agent(agent_id: str, session: Session = Depends(get_session),
                 tenant: TenantContext = Depends(require("agents.deprecate")),
                 container: AppContainer = Depends(get_container)):
    try:
        registry.deprecate(session, tenant_id=tenant.tenant_id, agent_id=agent_id,
                           actor=tenant.principal, sealer=container.sealer)
        audit_admin(container, session, tenant, event_type="AgentDeprecated",
                    action="agent.deprecate", inputs={"agent_id": agent_id})
        session.commit()
        return Response(status_code=204)
    except Exception as exc:
        raise http_error(exc) from exc


@router.post("/{agent_id}/validate")
def validate_agent(agent_id: str, body: AgentValidate, session: Session = Depends(get_session),
                   tenant: TenantContext = Depends(require("agents.validate")),
                   container: AppContainer = Depends(get_container)):
    """Second-person validation of the current version. Not available to the creator."""
    try:
        row = registry.validate_agent(session, tenant_id=tenant.tenant_id, agent_id=agent_id,
                                      actor=tenant.principal, note=body.note,
                                      sealer=container.sealer)
        audit_admin(container, session, tenant, event_type="AgentValidated",
                    action="agent.validate",
                    inputs={"agent_id": row.id, "version": row.version, "note": body.note})
        session.commit()
        return registry.to_dict(row)
    except Exception as exc:
        raise http_error(exc) from exc


@router.post("/{agent_id}/activate")
def activate_agent(agent_id: str, body: AgentActivate, session: Session = Depends(get_session),
                   tenant: TenantContext = Depends(require("agents.activate")),
                   container: AppContainer = Depends(get_container)):
    cfg = container.settings
    try:
        candidate = registry.get_agent(session, tenant.tenant_id, agent_id)
        model_cfg = candidate.model_config or {}
        model_inventory.check_model(
            session, cfg, tenant.tenant_id,
            model_cfg.get("provider", cfg.default_model_provider),
            model_cfg.get("model", cfg.default_model))
        row = registry.activate(
            session, tenant_id=tenant.tenant_id, agent_id=agent_id, actor=tenant.principal,
            require_validation=cfg.require_agent_validation or cfg.is_production,
            sealer=container.sealer)
        audit_admin(container, session, tenant, event_type="AgentActivated",
                    action="agent.activate", inputs={"agent_id": row.id, "version": row.version})
        session.commit()
        return registry.to_dict(row)
    except Exception as exc:
        raise http_error(exc) from exc
