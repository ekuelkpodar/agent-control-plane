"""Model inventory, tenant region, and agent drift."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.agents import registry
from acp.api.deps import get_container, get_session, require
from acp.api.routers._common import actor_of, audit_admin, http_error
from acp.core.container import AppContainer
from acp.core.tenant import TenantContext
from acp.db.models import ModelRecord
from acp.governance import drift, model_inventory

router = APIRouter(tags=["models"])


class ModelCreate(BaseModel):
    provider: str
    name: str
    version: str = ""
    owner: str = ""
    purpose: str = ""
    risk_tier: str = "medium"
    region: str = ""


class ModelApprove(BaseModel):
    # Evidence the approver relied on: evaluation ids, report links, limitations.
    validation: dict = Field(default_factory=dict)


class ModelEvaluation(BaseModel):
    suite: str
    metrics: dict[str, float]
    # What was evaluated against and where the full report lives.
    dataset_digest: str = ""
    evidence: str = ""


class QualityScore(BaseModel):
    metric: str = "quality"
    score: float                      # 0..1, higher is better
    source: str = ""                  # human_review, evaluator, regression_suite, ...
    task_id: str | None = None
    model_id: str = ""
    evidence: str = ""


class TenantRegion(BaseModel):
    region: str


@router.post("/models", status_code=201)
def register_model(body: ModelCreate, session: Session = Depends(get_session),
                   tenant: TenantContext = Depends(require("models.register")),
                   container: AppContainer = Depends(get_container)):
    try:
        row = model_inventory.register(session, tenant_id=tenant.tenant_id,
                                       created_by=tenant.principal, **body.model_dump())
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except Exception as exc:
        raise http_error(exc) from exc
    audit_admin(container, session, tenant, event_type="ModelRegistered",
                action="model.register", inputs=model_inventory.to_dict(row))
    return model_inventory.to_dict(row)


@router.get("/models")
def list_models(session: Session = Depends(get_session),
                tenant: TenantContext = Depends(require("models.read"))):
    rows = session.execute(select(ModelRecord).where(ModelRecord.tenant_id == tenant.tenant_id)
                           .order_by(ModelRecord.created_at.desc())).scalars().all()
    return {"items": [model_inventory.to_dict(r) for r in rows]}


@router.post("/models/{model_id}/approve")
def approve_model(model_id: str, body: ModelApprove, session: Session = Depends(get_session),
                  tenant: TenantContext = Depends(require("models.approve")),
                  container: AppContainer = Depends(get_container)):
    """Independent validation: recorded with the approver and their evidence.
    The person who registered the model cannot approve it."""
    try:
        row = model_inventory.approve(session, tenant_id=tenant.tenant_id, model_id=model_id,
                                      approver=tenant.principal, validation=body.validation,
                                      settings=container.settings)
    except Exception as exc:
        raise http_error(exc) from exc
    audit_admin(container, session, tenant, event_type="ModelApproved", action="model.approve",
                inputs={"model_id": row.id, "provider": row.provider, "name": row.name,
                        "version": row.version, "validation": row.validation})
    return model_inventory.to_dict(row)


@router.post("/models/{model_id}/evaluations", status_code=201)
def record_model_evaluation(model_id: str, body: ModelEvaluation,
                            session: Session = Depends(get_session),
                            tenant: TenantContext = Depends(require("models.register")),
                            container: AppContainer = Depends(get_container)):
    """Record an evaluation run against a model. Approval is refused until the
    latest results meet the gates for the model's risk tier."""
    try:
        entry = model_inventory.record_evaluation(
            session, tenant_id=tenant.tenant_id, model_id=model_id,
            recorded_by=tenant.principal, **body.model_dump())
        row = model_inventory.get(session, tenant.tenant_id, model_id)
        gates = model_inventory.gate_status(container.settings, row)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except Exception as exc:
        raise http_error(exc) from exc
    audit_admin(container, session, tenant, event_type="ModelEvaluationRecorded",
                action="model.evaluate",
                inputs={"model_id": model_id, **entry, "gates_passed": gates["passed"]})
    return {"evaluation": entry, "gates": gates}


@router.get("/models/{model_id}/gates")
def model_gates(model_id: str, session: Session = Depends(get_session),
                tenant: TenantContext = Depends(require("models.read")),
                container: AppContainer = Depends(get_container)):
    try:
        row = model_inventory.get(session, tenant.tenant_id, model_id)
        return model_inventory.gate_status(container.settings, row)
    except ValueError as exc:
        raise HTTPException(500, str(exc)) from exc
    except Exception as exc:
        raise http_error(exc) from exc


@router.post("/models/{model_id}/retire")
def retire_model(model_id: str, session: Session = Depends(get_session),
                 tenant: TenantContext = Depends(require("models.approve")),
                 container: AppContainer = Depends(get_container)):
    try:
        row = model_inventory.retire(session, tenant_id=tenant.tenant_id, model_id=model_id)
    except Exception as exc:
        raise http_error(exc) from exc
    audit_admin(container, session, tenant, event_type="ModelRetired", action="model.retire",
                inputs={"model_id": row.id})
    return model_inventory.to_dict(row)


@router.get("/agents/{agent_id}/drift")
def agent_drift(agent_id: str, window_hours: float = 24, baseline_days: float = 7,
                session: Session = Depends(get_session),
                tenant: TenantContext = Depends(require("agents.read")),
                container: AppContainer = Depends(get_container)):
    """Recent behaviour of the agent against its own baseline."""
    try:
        registry.get_agent(session, tenant.tenant_id, agent_id)
    except Exception as exc:
        raise http_error(exc) from exc
    return drift.assess(session, container.settings, tenant.tenant_id, agent_id,
                        window_hours=window_hours, baseline_days=baseline_days)


@router.post("/agents/{agent_id}/quality", status_code=201)
def record_quality(agent_id: str, body: QualityScore, session: Session = Depends(get_session),
                   tenant: TenantContext = Depends(require("evaluations.record")),
                   container: AppContainer = Depends(get_container)):
    """Record a quality score for the agent's output. The drift monitor
    compares recent scores with the agent's baseline."""
    try:
        registry.get_agent(session, tenant.tenant_id, agent_id)
        return drift.record_quality(
            container.audit_ledger, session, tenant_id=tenant.tenant_id, agent_id=agent_id,
            actor=actor_of(tenant), **body.model_dump())
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except Exception as exc:
        raise http_error(exc) from exc


@router.get("/tenant/region")
def get_region(session: Session = Depends(get_session),
               tenant: TenantContext = Depends(require("ops.read")),
               container: AppContainer = Depends(get_container)):
    return {"tenant_region": model_inventory.tenant_region(session, tenant.tenant_id),
            "deployment_region": container.settings.region}


@router.put("/tenant/region")
def set_region(body: TenantRegion, request: Request, session: Session = Depends(get_session),
               tenant: TenantContext = Depends(require("platform.residency")),
               container: AppContainer = Depends(get_container)):
    """Pin the tenant to a region (platform_admin). From then on only a
    deployment declaring that region serves it, and its models and HTTP tools
    must be in that region."""
    row = model_inventory.set_tenant_region(session, tenant.tenant_id, body.region.strip())
    gate = getattr(request.state, "residency", None)
    if gate is not None:
        gate.forget(tenant.tenant_id)
    audit_admin(container, session, tenant, event_type="TenantRegionChanged",
                action="tenant.region", inputs={"region": row.region})
    return {"tenant_region": row.region, "deployment_region": container.settings.region}
