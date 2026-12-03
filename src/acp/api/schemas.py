"""Pydantic request/response schemas for /api/v1."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


# ---------------------------------------------------------------- agents
class AgentCreate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str
    description: str = ""
    capabilities: list[str] = Field(default_factory=list)
    # `model_config` is reserved by pydantic; the alias keeps the REST contract.
    model_config_: dict[str, Any] = Field(default_factory=dict, alias="model_config")
    tool_ids: list[str] = Field(default_factory=list)
    system_instructions: str = ""
    # Highest tool risk class this agent may ever invoke (low|medium|high|critical).
    max_risk_level: str = Field(default="high", pattern="^(low|medium|high|critical)$")
    # Inventory record: owner, business_purpose, risk_tier, data_classes, ...
    governance: dict[str, Any] = Field(default_factory=dict)


class AgentUpdate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str | None = None
    description: str | None = None
    capabilities: list[str] | None = None
    model_config_: dict[str, Any] | None = Field(default=None, alias="model_config")
    tool_ids: list[str] | None = None
    system_instructions: str | None = None
    max_risk_level: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")
    governance: dict[str, Any] | None = None


class AgentActivate(BaseModel):
    version: int | None = None


class AgentValidate(BaseModel):
    note: str = ""


# ---------------------------------------------------------------- tasks
class TaskCreate(BaseModel):
    goal: str
    input: dict[str, Any] | None = Field(default_factory=dict)
    agent_id: str | None = None  # OPTIONAL: router selects when omitted
    budget_limit: float | None = None


# ---------------------------------------------------------------- tools
class ToolCreate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    name: str
    description: str = ""
    tool_schema: dict[str, Any] = Field(default_factory=dict, alias="schema")  # JSON schema
    risk_class: str = "low"  # low | medium | high | critical
    auth: dict[str, Any] = Field(default_factory=dict)
    cost_per_call: float = 0.0
    owner: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class ToolInvoke(BaseModel):
    args: dict[str, Any] = Field(default_factory=dict)
    task_id: str | None = None
    agent_id: str | None = None  # required when task_id is not given
    # An approved approval for exactly this call (same tool, agent and args).
    approval_id: str | None = None


# ---------------------------------------------------------------- approvals
class ApprovalDelegationCreate(BaseModel):
    delegate: str
    expires_in_hours: float = 24
    max_risk_level: str = "critical"
    reason: str = ""


class ApprovalDecide(BaseModel):
    # The approver is the authenticated caller. A client-supplied name is
    # accepted so 0.1 clients keep working, and ignored.
    decided_by: str | None = None
    note: str | None = None


# ---------------------------------------------------------------- admin
class ApiKeyCreate(BaseModel):
    principal: str
    role: str
    description: str = ""
    ttl_days: int | None = None
    tenant_id: str | None = None  # platform_admin only; defaults to the caller's tenant


class PolicyPut(BaseModel):
    name: str = "tenant-policy"
    content: dict[str, Any]
    mode: str = "active"  # active | shadow (evaluated, never enforced)


class KillSwitch(BaseModel):
    scope: str  # global | tenant | agent
    engaged: bool
    agent_id: str | None = None
    reason: str = ""


class LegalHold(BaseModel):
    engaged: bool
    reason: str = ""


# ---------------------------------------------------------------- budgets / cost
class BudgetCreate(BaseModel):
    scope: str  # task | agent | tenant
    scope_id: str
    limit: float


# ---------------------------------------------------------------- evaluations
class EvaluationCreate(BaseModel):
    agent_id: str | None = None
    task_id: str | None = None
    metrics: list[str] = Field(default_factory=list)
