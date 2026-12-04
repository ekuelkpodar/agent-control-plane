"""DI container: all components constructed once, injected explicitly.
No hidden global state — the container lives on app.state."""

from __future__ import annotations

from dataclasses import dataclass, field

from acp.core import posture
from acp.core.config import Settings
from acp.core.crypto import KeyRing, build_cipher, build_signer, build_vault_client
from acp.core.utils import configure_redaction
from acp.db import get_engine, get_session_factory, init_db
from acp.evaluation import run_evaluation  # noqa: F401  (re-export for services)
from acp.events import EventBus, InProcessEventBus, RedisStreamsEventBus
from acp.governance.audit import AuditLedger
from acp.governance.delegation import DelegationIssuer
from acp.governance.integrity import RegistrySealer
from acp.governance.policy import build_policy_engine, build_shadow_policy_engine
from acp.governance.risk import RiskEngine
from acp.governance.secrets import build_secret_broker
from acp.knowledge import KnowledgeService
from acp.learning import LearningService
from acp.memory import PostgresMemoryStore
from acp.observability import configure_observability
from acp.planner import build_planner
from acp.router import WeightedRouter
from acp.tools import LocalFunctionToolExecutor  # noqa: F401  (re-export)
from acp.tools.runtime import DispatchingToolExecutor
from acp.workflow import PostgresDurableRunner


@dataclass
class AppContainer:
    settings: Settings
    session_factory: object = field(repr=False)
    policy_engine: object = field(repr=False)
    risk_engine: RiskEngine = field(repr=False)
    audit_ledger: AuditLedger = field(repr=False)
    event_bus: EventBus = field(repr=False)
    delegation_issuer: DelegationIssuer = field(repr=False)
    secret_broker: object = field(repr=False)
    sealer: RegistrySealer = field(repr=False)
    tool_executor: DispatchingToolExecutor = field(repr=False)
    planner: object = field(repr=False)
    router: WeightedRouter = field(repr=False)
    workflow_runner: PostgresDurableRunner = field(repr=False)
    memory_store: PostgresMemoryStore = field(repr=False)
    knowledge: KnowledgeService = field(repr=False)
    learning: LearningService = field(repr=False)
    posture_findings: list = field(default_factory=list, repr=False)
    shadow_policy_engine: object = field(default=None, repr=False)

    def session(self):
        return self.session_factory()


def build_container(settings: Settings | None = None, *, component: str = "api") -> AppContainer:
    from acp.core.config import settings as default_settings

    settings = settings or default_settings
    # Static checks first: in production, fail before touching anything.
    if settings.is_production:
        problems = posture.findings(settings, component=component)
        if problems:
            raise posture.InsecureConfiguration(
                "refusing to start in production with an insecure configuration:\n  - "
                + "\n  - ".join(problems))
    configure_observability(otlp_endpoint=settings.otlp_endpoint)
    configure_redaction(strict=settings.redaction_strict,
                        public_keys=settings.redaction_public_keys,
                        extra_patterns=settings.redaction_extra_patterns,
                        detector=settings.redaction_detector)
    if settings.auto_migrate and not settings.is_production:
        init_db(settings.database_url)  # production schema is managed by Alembic only
    session_factory = get_session_factory(settings.database_url)
    findings = posture.enforce(settings, get_engine(settings.database_url), component=component)

    policy_engine = build_policy_engine(settings)
    risk_engine = RiskEngine(settings)
    uses_vault = (settings.signer_backend.lower() == "vault-transit"
                  or bool(settings.data_encryption_transit_key))
    vault = build_vault_client(settings) if uses_vault else None
    kms = None
    if settings.signer_backend.lower() == "aws-kms" or settings.data_encryption_kms_key_id:
        from acp.core.aws_kms import build_kms_client

        kms = build_kms_client(settings)
    ledger_signer = build_signer(settings, purpose="Audit ledger", vault=vault,
                                 seed_b64=settings.ledger_signing_key_b64,
                                 transit_key=settings.ledger_transit_key,
                                 kms=kms, kms_key=settings.ledger_kms_key_id)
    retired = KeyRing([k for k in settings.ledger_verify_keys_b64.split(",") if k.strip()])
    from acp.governance.timestamp import TimestampAuthority

    ledger = AuditLedger(ledger_signer, retired, build_cipher(settings, vault, kms),
                         tsa=TimestampAuthority.from_settings(settings))
    if settings.redis_url:
        event_bus: EventBus = RedisStreamsEventBus(settings.redis_url)
    else:
        event_bus = InProcessEventBus()

    container = AppContainer(
        settings=settings,
        session_factory=session_factory,
        policy_engine=policy_engine,
        risk_engine=risk_engine,
        audit_ledger=ledger,
        event_bus=event_bus,
        delegation_issuer=DelegationIssuer(build_signer(
            settings, purpose="Delegation token", vault=vault,
            seed_b64=settings.delegation_signing_key_b64,
            transit_key=settings.delegation_transit_key,
            kms=kms, kms_key=settings.delegation_kms_key_id)),
        secret_broker=build_secret_broker(settings),
        sealer=RegistrySealer(ledger_signer, ledger.keyring),
        tool_executor=DispatchingToolExecutor(settings),
        planner=build_planner(settings.planner),
        router=WeightedRouter(),
        workflow_runner=PostgresDurableRunner(settings),
        memory_store=PostgresMemoryStore(),
        knowledge=KnowledgeService(),
        learning=LearningService(policy_engine),
        posture_findings=findings,
        shadow_policy_engine=build_shadow_policy_engine(settings),
    )
    return container
