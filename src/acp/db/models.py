"""SQLAlchemy 2.0 declarative models.

Portability rule: sqlalchemy.JSON, String(36) ids, naive UTC DateTime,
no PG-only DDL in the models. Database-level guards (append-only triggers on
the audit ledger, Postgres row-level security) live in acp.db.guards and are
installed by the Alembic migrations and by init_db().
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from acp.core.utils import utcnow


class Base(DeclarativeBase):
    pass


def _id() -> Mapped[str]:
    return mapped_column(String(36), primary_key=True)


def _ts() -> Mapped[datetime]:
    return mapped_column(DateTime, default=utcnow, nullable=False)


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    # Tenant kill switch: no task executes and no tool is invoked while set.
    suspended: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    suspended_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # Legal hold: blocks erasure and retention purges of audit payloads.
    legal_hold: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Data residency: the region this tenant's data must stay in ("" = unpinned).
    # A deployment serving another region refuses the tenant's requests.
    region: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = _ts()


class SystemFlag(Base):
    """Fleet-wide switches (e.g. key 'global_kill'). Not tenant-scoped."""

    __tablename__ = "system_flags"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    updated_by: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    updated_at: Mapped[datetime] = _ts()


class ApiKey(Base):
    """Per-principal API credential. Only a SHA-256 of the secret is stored."""

    __tablename__ = "api_keys"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # public key id
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    principal: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    secret_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    created_at: Mapped[datetime] = _ts()
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="created")
    capabilities: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    model_config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    tool_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    system_instructions: Mapped[str] = mapped_column(Text, nullable=False, default="")
    max_risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="high")
    # Inventory record: owner, business_purpose, risk_tier, data_classes,
    # validation_status, validated_by, validated_at, validated_version.
    governance: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_by: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    suspended: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)  # agent kill switch
    # Control-plane signature over the authority-bearing fields (see acp.governance.integrity).
    integrity_sig: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class AgentLifecycleEvent(Base):
    __tablename__ = "agent_lifecycle_events"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    from_status: Mapped[str] = mapped_column(String(32), nullable=False)
    to_status: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    at: Mapped[datetime] = _ts()


class Tool(Base):
    __tablename__ = "tools"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    risk_class: Mapped[str] = mapped_column(String(16), nullable=False, default="low")
    schema: Mapped[dict] = mapped_column("tool_schema", JSON, nullable=False, default=dict)
    auth: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    cost_per_call: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    owner: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    metadata_: Mapped[dict] = mapped_column("metadata", JSON, nullable=False, default=dict)
    created_by: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    integrity_sig: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    created_at: Mapped[datetime] = _ts()


class Task(Base):
    __tablename__ = "tasks"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    goal: Mapped[str] = mapped_column(Text, nullable=False)
    input: Mapped[dict] = mapped_column("task_input", JSON, nullable=False, default=dict)
    agent_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="created", index=True)
    plan: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    risk_assessment: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    cost_estimate: Mapped[float | None] = mapped_column(Float, nullable=True)
    cost_incurred: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    budget_limit: Mapped[float | None] = mapped_column(Float, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    # Set when execution is handed to the worker (POST /tasks/{id}/execute?mode=async).
    queued_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class TaskStep(Base):
    __tablename__ = "task_steps"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    task_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    step_id: Mapped[str] = mapped_column(String(128), nullable=False)
    name: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    tool_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    args: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    checkpointed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class Approval(Base):
    __tablename__ = "approvals"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    task_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    action_summary: Mapped[str] = mapped_column(Text, nullable=False)
    action_detail: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="low")
    reasons: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="requested", index=True)
    requested_at: Mapped[datetime] = _ts()
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    decided_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Authenticated principal whose request needs approving (never an approver).
    requested_by: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    # SHA-256 of exactly what is being approved; execution re-checks it.
    action_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    required_approvals: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    # [{principal, role, auth_method, decision, note, at}] — one per distinct approver.
    decisions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    # Single-use for direct tool invocations.
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Set by the worker when the request waited past the escalation threshold.
    escalated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    escalation_level: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class ApprovalDelegation(Base):
    """An approver hands their approval authority to another principal for a
    bounded period (cover for absence). Decisions made under it are recorded
    as the delegate acting on behalf of the delegator."""

    __tablename__ = "approval_delegations"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    delegator: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    delegator_role: Mapped[str] = mapped_column(String(32), nullable=False)
    delegate: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    max_risk_level: Mapped[str] = mapped_column(String(16), nullable=False, default="critical")
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    starts_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = _ts()


class AuditEntry(Base):
    """Append-only, hash-chained, Ed25519-signed ledger. Per-tenant chains."""

    __tablename__ = "audit_entries"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    # Gapless per-tenant position in the chain (1, 2, 3, ...).
    tenant_seq: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    task_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    timestamp: Mapped[datetime] = _ts()
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    action: Mapped[str] = mapped_column(String(256), nullable=False)
    inputs_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    policy: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    risk: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    delegation_chain: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    result: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[str] = mapped_column(String(128), nullable=False)
    key_id: Mapped[str] = mapped_column(String(32), nullable=False, default="")  # signing key
    # Versions in force for this decision: agent_version, tool_version, model, ...
    context: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class AuditChainHead(Base):
    """Signed head of each tenant's chain. Locked for every append (serializes
    writers) and compared by verify() (detects truncation)."""

    __tablename__ = "audit_chain_heads"
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    entry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    head_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    key_id: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    updated_at: Mapped[datetime] = _ts()


class AuditCheckpoint(Base):
    """Record of chain heads published to external (non-rewritable) sinks."""

    __tablename__ = "audit_checkpoints"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    entry_count: Mapped[int] = mapped_column(Integer, nullable=False)
    head_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    signature: Mapped[str] = mapped_column(String(128), nullable=False)
    key_id: Mapped[str] = mapped_column(String(32), nullable=False)
    sinks: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    # RFC 3161 time-stamp token (base64 DER TimeStampResp) over the checkpoint,
    # from an external time-stamping authority; None when no TSA is configured.
    tsa_token: Mapped[str | None] = mapped_column(Text, nullable=True)
    tsa_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    # OCSP response (base64 DER) for the TSA certificate, fetched when the
    # token was made, so revocation status can be checked offline later.
    tsa_ocsp: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = _ts()


class AuditPayload(Base):
    """Encrypted evidence for a ledger entry (redacted inputs/outputs).

    The ledger keeps only the digest; this row holds the content, encrypted
    under the tenant's data key. It is deletable (erasure, retention) without
    breaking the chain.
    """

    __tablename__ = "audit_payloads"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True)  # == audit_entries.seq
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = _ts()


class TenantDataKey(Base):
    """Per-tenant data key, wrapped by the master key. Deleting it
    crypto-shreds every payload of the tenant."""

    __tablename__ = "tenant_data_keys"
    tenant_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    wrapped_key: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = _ts()


class Event(Base):
    """Selectively event-sourced domain events (audit-adjacent; workflow history)."""

    __tablename__ = "events"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    task_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    agent_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = _ts()


class Outbox(Base):
    """Transactional outbox: written in the same DB tx as domain changes, relayed by the worker."""

    __tablename__ = "outbox"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = _ts()
    published_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Delegation(Base):
    __tablename__ = "delegations"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    jti: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    subject: Mapped[str] = mapped_column(String(256), nullable=False)  # human user
    actor_agent_id: Mapped[str] = mapped_column(String(36), nullable=False)
    task_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    scope_tools: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    audience: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = _ts()


class Budget(Base):
    __tablename__ = "budgets"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    scope: Mapped[str] = mapped_column(String(16), nullable=False)  # task | agent | tenant
    scope_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    limit: Mapped[float] = mapped_column(Float, nullable=False)
    created_at: Mapped[datetime] = _ts()


class CostRecord(Base):
    __tablename__ = "cost_records"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    task_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    agent_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    tool_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    amount: Mapped[float] = mapped_column(Float, nullable=False)
    detail: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = _ts()


class PolicyBundle(Base):
    __tablename__ = "policy_bundles"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    content: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    bundle_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    # "<key id>:<signature>" over the bundle; verified whenever it is loaded.
    integrity_sig: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    # active: enforced. shadow: evaluated alongside, never enforced.
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="active", index=True)
    created_by: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    created_at: Mapped[datetime] = _ts()


class MemoryEntry(Base):
    __tablename__ = "memory_entries"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    namespace: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    key: Mapped[str] = mapped_column(String(256), nullable=False)
    value: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    provenance: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    quarantined: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class KnowledgeSource(Base):
    __tablename__ = "knowledge_sources"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(256), nullable=False)
    uri: Mapped[str] = mapped_column(String(1024), nullable=False, default="")
    trust_level: Mapped[str] = mapped_column(String(16), nullable=False, default="untrusted")
    created_at: Mapped[datetime] = _ts()


class KnowledgeChunk(Base):
    __tablename__ = "knowledge_chunks"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    source_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    provenance: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = _ts()


class Evaluation(Base):
    __tablename__ = "evaluations"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    agent_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    task_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    metrics: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    results: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="completed")
    created_at: Mapped[datetime] = _ts()


class LearningProposal(Base):
    """Propose-only learning: proposals need policy pass + human approval. No self-modification."""

    __tablename__ = "learning_proposals"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    proposal_type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    policy_decision: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="proposed")
    created_at: Mapped[datetime] = _ts()


class AuthFailure(Base):
    """Failed authentications per client address and minute, shared by every
    replica (the throttle counter). Not tenant data."""

    __tablename__ = "auth_failures"
    client: Mapped[str] = mapped_column(String(128), primary_key=True)
    window: Mapped[int] = mapped_column(Integer, primary_key=True)  # unix minute
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class ModelRecord(Base):
    """Model inventory: every model an agent may call, with an owner, a risk
    tier and an approval state (SR 11-7 style inventory)."""

    __tablename__ = "model_inventory"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    owner: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    purpose: Mapped[str] = mapped_column(Text, nullable=False, default="")
    risk_tier: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    region: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    # pending -> approved -> retired; only approved models may be invoked when
    # model approval is required.
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", index=True)
    validation: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_by: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    approved_by: Mapped[str | None] = mapped_column(String(256), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = _ts()
    __table_args__ = (UniqueConstraint("tenant_id", "provider", "name", "version",
                                       name="uq_model_inventory"),)


class ScimUser(Base):
    """A user provisioned by the identity provider over SCIM 2.0. When SCIM is
    enforced, SSO users must exist here and be active."""

    __tablename__ = "scim_users"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    user_name: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    external_id: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    display_name: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    emails: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = _ts()
    __table_args__ = (UniqueConstraint("tenant_id", "user_name", name="uq_scim_user"),)


class ScimGroup(Base):
    __tablename__ = "scim_groups"
    id: Mapped[str] = _id()
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(256), nullable=False)
    external_id: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    members: Mapped[list] = mapped_column(JSON, nullable=False, default=list)  # ScimUser ids
    created_at: Mapped[datetime] = _ts()
    updated_at: Mapped[datetime] = _ts()
    __table_args__ = (UniqueConstraint("tenant_id", "display_name", name="uq_scim_group"),)


class SamlAssertionSeen(Base):
    """Replay cache: a SAML assertion id is accepted once."""

    __tablename__ = "saml_assertions_seen"
    assertion_id: Mapped[str] = mapped_column(String(256), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
