"""Model inventory and data residency.

Inventory
    Every model an agent may call is a record with an owner, a purpose, a risk
    tier, a hosting region and an approval state. A model is approved by
    someone other than the person who registered it, and only once the
    evaluation results recorded against it meet the thresholds configured for
    its risk tier (``ACP_MODEL_EVALUATION_GATES``). With model approval
    required (always in production) an agent cannot be activated on, or call,
    a model that is not approved.

Residency
    A tenant can be pinned to a region. A deployment declares the region it
    runs in (``ACP_REGION``) and refuses tenants pinned elsewhere, so their
    data is never written here. For a pinned tenant, models and HTTP tools
    must declare the same region or the call is denied.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from acp.core.errors import Conflict, NotFound, PolicyDenied
from acp.core.utils import new_id, utcnow
from acp.db.models import ModelRecord, Tenant

RISK_TIERS = ("low", "medium", "high", "critical")


def to_dict(row: ModelRecord) -> dict:
    return {"id": row.id, "provider": row.provider, "name": row.name, "version": row.version,
            "owner": row.owner, "purpose": row.purpose, "risk_tier": row.risk_tier,
            "region": row.region, "status": row.status, "validation": row.validation,
            "created_by": row.created_by, "approved_by": row.approved_by,
            "approved_at": row.approved_at.isoformat() if row.approved_at else None,
            "created_at": row.created_at.isoformat()}


def register(session: Session, *, tenant_id: str, provider: str, name: str, version: str = "",
             owner: str = "", purpose: str = "", risk_tier: str = "medium", region: str = "",
             created_by: str = "") -> ModelRecord:
    if risk_tier not in RISK_TIERS:
        raise ValueError(f"risk_tier must be one of {RISK_TIERS}")
    exists = session.execute(select(ModelRecord).where(
        ModelRecord.tenant_id == tenant_id, ModelRecord.provider == provider,
        ModelRecord.name == name, ModelRecord.version == version)).scalars().first()
    if exists is not None:
        raise Conflict("this model version is already in the inventory")
    row = ModelRecord(id=new_id(), tenant_id=tenant_id, provider=provider, name=name,
                      version=version, owner=owner or created_by, purpose=purpose,
                      risk_tier=risk_tier, region=region, created_by=created_by)
    session.add(row)
    session.flush()
    return row


def get(session: Session, tenant_id: str, model_id: str) -> ModelRecord:
    row = session.execute(select(ModelRecord).where(
        ModelRecord.id == model_id, ModelRecord.tenant_id == tenant_id)).scalars().first()
    if row is None:
        raise NotFound("model not found")
    return row


def approve(session: Session, *, tenant_id: str, model_id: str, approver: str,
            validation: dict | None = None, settings=None) -> ModelRecord:
    row = get(session, tenant_id, model_id)
    if row.status == "retired":
        raise Conflict("a retired model cannot be approved")
    if row.created_by and row.created_by == approver:
        raise PolicyDenied("independent validation: the person who registered a model "
                           "cannot approve it")
    gates = gate_status(settings, row) if settings is not None else {"passed": True, "checks": []}
    if not gates["passed"]:
        failing = ", ".join(
            f"{c['metric']} ({'no result' if c['value'] is None else c['value']})"
            for c in gates["checks"] if not c["passed"])
        raise PolicyDenied(f"evaluation gate not met for a {row.risk_tier}-risk model: {failing}")
    row.status = "approved"
    row.approved_by = approver
    row.approved_at = utcnow()
    # The evidence the approver adds cannot replace the recorded evaluations.
    extra = {k: v for k, v in (validation or {}).items() if k not in ("evaluations", "gates")}
    row.validation = {**(row.validation or {}), **extra, "gates": gates["checks"]}
    session.flush()
    return row


def evaluation_gates(settings, risk_tier: str) -> dict[str, dict]:
    """The thresholds that apply to ``risk_tier``: its own and those of every
    lower tier (a stricter tier never has fewer gates)."""
    import json

    raw = (getattr(settings, "model_evaluation_gates", "") or "").strip()
    if not raw:
        return {}
    try:
        configured = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"ACP_MODEL_EVALUATION_GATES is not valid JSON: {exc}") from exc
    gates: dict[str, dict] = {}
    for tier in RISK_TIERS[: RISK_TIERS.index(risk_tier) + 1]:
        for metric, bound in (configured.get(tier) or {}).items():
            if isinstance(bound, (int, float)):
                bound = {"min": bound}
            if not isinstance(bound, dict) or not set(bound) <= {"min", "max"} or not bound:
                raise ValueError(f"gate for {tier}.{metric} must be a number or "
                                 "an object with min and/or max")
            gates[metric] = {k: float(v) for k, v in bound.items()}
    return gates


def record_evaluation(session: Session, *, tenant_id: str, model_id: str, recorded_by: str,
                      suite: str, metrics: dict[str, float], dataset_digest: str = "",
                      evidence: str = "") -> dict:
    """Attach the result of an evaluation run to a model. Results accumulate;
    the gate looks at the latest value of each metric."""
    import math

    row = get(session, tenant_id, model_id)
    if row.status == "retired":
        raise Conflict("a retired model cannot be evaluated")
    if not suite or not metrics:
        raise ValueError("an evaluation needs a suite name and at least one metric")
    clean: dict[str, float] = {}
    for name, value in metrics.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not math.isfinite(value):
            raise ValueError(f"metric {name!r} must be a finite number")
        clean[str(name)] = float(value)
    entry = {"id": new_id(), "suite": suite, "metrics": clean, "dataset_digest": dataset_digest,
             "evidence": evidence, "recorded_by": recorded_by,
             "recorded_at": utcnow().isoformat()}
    validation = dict(row.validation or {})
    validation["evaluations"] = [*(validation.get("evaluations") or []), entry]
    row.validation = validation
    session.flush()
    return entry


def gate_status(settings, row: ModelRecord) -> dict:
    """Each gate for this model's tier against the latest recorded value."""
    latest: dict[str, dict] = {}
    for entry in (row.validation or {}).get("evaluations") or []:
        for metric, value in (entry.get("metrics") or {}).items():
            latest[metric] = {"value": value, "evaluation_id": entry.get("id"),
                              "recorded_by": entry.get("recorded_by")}
    checks, passed = [], True
    for metric, bound in evaluation_gates(settings, row.risk_tier).items():
        got = latest.get(metric)
        ok = got is not None and (
            ("min" not in bound or got["value"] >= bound["min"])
            and ("max" not in bound or got["value"] <= bound["max"]))
        passed = passed and ok
        checks.append({"metric": metric, **bound, "value": got["value"] if got else None,
                       "evaluation_id": got["evaluation_id"] if got else None, "passed": ok})
    return {"passed": passed, "checks": checks}


def retire(session: Session, *, tenant_id: str, model_id: str) -> ModelRecord:
    row = get(session, tenant_id, model_id)
    row.status = "retired"
    session.flush()
    return row


def find(session: Session, tenant_id: str, provider: str, name: str) -> ModelRecord | None:
    """The record governing (provider, name): an approved version if there is
    one, otherwise the most recent."""
    rows = session.execute(select(ModelRecord).where(
        ModelRecord.tenant_id == tenant_id, ModelRecord.provider == provider,
        ModelRecord.name == name).order_by(ModelRecord.created_at.desc())).scalars().all()
    return next((r for r in rows if r.status == "approved"), rows[0] if rows else None)


def tenant_region(session: Session, tenant_id: str) -> str:
    tenant = session.get(Tenant, tenant_id)
    return (tenant.region if tenant else "") or ""


def set_tenant_region(session: Session, tenant_id: str, region: str) -> Tenant:
    tenant = session.get(Tenant, tenant_id)
    if tenant is None:
        tenant = Tenant(id=tenant_id, name=tenant_id)
        session.add(tenant)
    tenant.region = region
    session.flush()
    return tenant


def check_model(session: Session, settings, tenant_id: str, provider: str, name: str) -> dict:
    """Raise PolicyDenied unless this tenant may call this model. Returns what
    the audit entry should record about the model."""
    record = find(session, tenant_id, provider, name)
    required = settings.require_model_approval or settings.is_production
    if required:
        if record is None:
            raise PolicyDenied(f"model {provider}/{name} is not in the model inventory")
        if record.status != "approved":
            raise PolicyDenied(f"model {provider}/{name} is {record.status}, not approved")
    pinned = tenant_region(session, tenant_id)
    if pinned:
        if record is None or not record.region:
            raise PolicyDenied(
                f"data residency: tenant is pinned to {pinned!r} and model {provider}/{name} "
                "declares no region")
        if record.region != pinned:
            raise PolicyDenied(
                f"data residency: tenant is pinned to {pinned!r}, model {provider}/{name} "
                f"is hosted in {record.region!r}")
    if record is None:
        return {"inventory": None}
    return {"inventory": {"id": record.id, "version": record.version, "status": record.status,
                          "risk_tier": record.risk_tier, "region": record.region,
                          "approved_by": record.approved_by}}


def check_tool_region(session: Session, tenant_id: str, tool: dict) -> None:
    """For a region-pinned tenant, a tool that leaves the control plane (HTTP
    or a remote MCP server) must declare the same region."""
    meta = tool.get("metadata") or {}
    if not (meta.get("http") or meta.get("mcp")):
        return
    pinned = tenant_region(session, tenant_id)
    if not pinned:
        return
    region = meta.get("region") or ""
    if region != pinned:
        raise PolicyDenied(
            f"data residency: tenant is pinned to {pinned!r}, tool {tool.get('name')!r} "
            f"sends data to {region or 'an undeclared region'!r}")
