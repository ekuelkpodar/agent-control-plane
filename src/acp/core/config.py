"""Runtime configuration (pydantic-settings).

Every setting is read from ``ACP_<NAME>``. The infrastructure URLs also accept
the conventional unprefixed names (``DATABASE_URL``, ``REDIS_URL``, ``OPA_URL``,
``OTEL_EXPORTER_OTLP_ENDPOINT``) so compose files, CI and Kubernetes manifests
that use them configure the service instead of being silently ignored.

``ACP_ENVIRONMENT=production`` turns on the startup posture check in
``acp.core.posture``: the service refuses to start with development defaults.
"""

from __future__ import annotations

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_DEV_API_KEY = "dev-key-change-me"


def _env(name: str, *extra: str) -> AliasChoices:
    # The ACP_-prefixed name wins when both are set.
    return AliasChoices(f"ACP_{name.upper()}", *extra)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ACP_", extra="ignore", populate_by_name=True)

    # --- Deployment profile ---
    environment: str = Field(default="development")  # development | production

    # --- Database ---
    database_url: str = Field(default="sqlite:///./acp.db",
                              validation_alias=_env("database_url", "DATABASE_URL"))
    # create_all on startup. Development only: production must run `alembic upgrade head`.
    auto_migrate: bool = Field(default=True)

    # --- Authentication ---
    # Bootstrap credential: authenticates as platform_admin and may address any
    # tenant via X-Tenant-ID. Use it to provision per-principal API keys, then
    # disable it (ACP_BOOTSTRAP_KEY_ENABLED=false). Never the day-to-day credential.
    api_key: str = Field(default=DEFAULT_DEV_API_KEY)
    bootstrap_key_enabled: bool = Field(default=True)
    require_tenant_header: bool = Field(default=True)  # for the bootstrap credential only
    auth_max_failures_per_minute: int = Field(default=20)  # per client address; then 429
    # database: the counter is shared by every replica. memory: per process.
    auth_throttle_backend: str = Field(default="database")

    # OIDC bearer tokens (human users via the enterprise IdP).
    oidc_issuer: str | None = Field(default=None)
    oidc_audience: str | None = Field(default=None)
    oidc_jwks_url: str | None = Field(default=None)
    oidc_jwks_json: str | None = Field(default=None)  # inline JWKS (air-gapped installs, tests)
    oidc_algorithms: str = Field(default="RS256,ES256,EdDSA")
    oidc_tenant_claim: str = Field(default="tenant")
    oidc_roles_claim: str = Field(default="roles")
    oidc_principal_claim: str = Field(default="sub")
    # "idp-group=acp_role,other-group=approver"; identity mapping when empty.
    oidc_role_map: str = Field(default="")

    # --- Integrations ---
    opa_url: str | None = Field(default=None, validation_alias=_env("opa_url", "OPA_URL"))
    opa_token: str | None = Field(default=None)  # bearer token for OPA's REST API
    # A second OPA holding a candidate policy: evaluated on every decision,
    # recorded next to the enforced one, never enforced.
    opa_shadow_url: str | None = Field(default=None)
    # TLS to OPA: CA bundle, and a client certificate for mutual TLS.
    opa_ca_file: str | None = Field(default=None)
    opa_client_cert_file: str | None = Field(default=None)
    opa_client_key_file: str | None = Field(default=None)
    redis_url: str | None = Field(default=None, validation_alias=_env("redis_url", "REDIS_URL"))
    otlp_endpoint: str | None = Field(
        default=None, validation_alias=_env("otlp_endpoint", "OTEL_EXPORTER_OTLP_ENDPOINT"))

    # --- Secret broker: env (dev) | vault | none ---
    secret_broker: str = Field(default="env")
    vault_addr: str | None = Field(default=None, validation_alias=_env("vault_addr", "VAULT_ADDR"))
    vault_token: str | None = Field(default=None, validation_alias=_env("vault_token", "VAULT_TOKEN"))
    vault_token_file: str | None = Field(default=None)
    vault_kv_mount: str = Field(default="secret")
    vault_path_prefix: str = Field(default="acp/tools")
    vault_namespace: str | None = Field(default=None)
    # Path prefixes tools may request dynamic credentials from, comma separated,
    # e.g. "database/creds/,aws/creds/". Empty: dynamic secrets are disabled.
    vault_dynamic_paths: str = Field(default="")
    # TLS to Vault: CA bundle, and a client certificate for mutual TLS.
    vault_ca_file: str | None = Field(default=None)
    vault_client_cert_file: str | None = Field(default=None)
    vault_client_key_file: str | None = Field(default=None)
    vault_transit_mount: str = Field(default="transit")

    # --- Key custody ---
    # local: private keys are read from the *_KEY_B64 settings below.
    # vault-transit: keys stay in Vault Transit; the service only asks for signatures.
    signer_backend: str = Field(default="local")
    # ed25519 (default) or ecdsa-p256 (FIPS deployments whose module lacks Ed25519).
    signature_algorithm: str = Field(default="ed25519")
    ledger_transit_key: str | None = Field(default=None)       # Vault transit key name
    delegation_transit_key: str | None = Field(default=None)
    # Wrap tenant data keys with a Vault Transit key instead of a local master key.
    data_encryption_transit_key: str | None = Field(default=None)
    # aws-kms: asymmetric ECC_NIST_P256 keys sign; a symmetric key wraps data keys.
    aws_kms_region: str = Field(default="")
    aws_kms_endpoint: str = Field(default="")      # VPC or FIPS endpoint; default is public
    ledger_kms_key_id: str | None = Field(default=None)        # key id, ARN or alias/...
    delegation_kms_key_id: str | None = Field(default=None)
    data_encryption_kms_key_id: str | None = Field(default=None)
    # Refuse to start unless OpenSSL runs a FIPS provider; no non-FIPS primitives.
    fips_mode: bool = Field(default=False)

    # --- Tool runtime ---
    # Hosts HTTP tools may call, comma separated ("*.example.com" allowed). A
    # tool must also list the host itself; empty = each tool's own list governs.
    tool_egress_allowed_hosts: str = Field(default="")
    tool_egress_allow_private: bool = Field(default=False)  # RFC 1918 / loopback targets
    tool_http_timeout_seconds: float = Field(default=15.0)
    tool_http_max_response_bytes: int = Field(default=1_048_576)
    # Limits for tools run in the subprocess sandbox.
    tool_sandbox_timeout_seconds: float = Field(default=20.0)
    tool_sandbox_memory_mb: int = Field(default=512)
    tool_sandbox_cpu_seconds: int = Field(default=10)
    # Import prefixes sandboxed tools may load their entry point from.
    tool_sandbox_allowed_modules: str = Field(default="")

    # --- Governance knobs ---
    approval_ttl_seconds: int = Field(default=900)  # approval expiry; timeout == DENY
    allow_self_approval: bool = Field(default=False)  # requester may never approve by default
    # Distinct approvers required per risk level, e.g. "critical:2,high:1".
    approvals_required_by_risk: str = Field(default="")
    # Open approvals older than this are escalated by the worker (0 = never):
    # flagged, audited, and announced to the webhook below.
    approval_escalate_after_seconds: int = Field(default=0)
    approval_escalation_webhook_url: str | None = Field(default=None)
    risk_approval_threshold: float = Field(default=70.0)
    high_risk_score: float = Field(default=50.0)
    critical_risk_score: float = Field(default=75.0)
    tenant_cost_approval_threshold: float = Field(default=5.0)
    budget_alert_thresholds: str = Field(default="50,80,95")
    # Agents must carry governance.validation_status == "validated" (set by a
    # second person) before activation. Always enforced in production.
    require_agent_validation: bool = Field(default=False)
    # Models must be approved in the inventory before agents may use them.
    # Always enforced in production.
    require_model_approval: bool = Field(default=False)
    # Evaluation gates: thresholds a model must have met, by risk tier, before
    # it can be approved. JSON, e.g.
    #   {"high": {"task_success": {"min": 0.95}, "harmful_output_rate": {"max": 0.01}}}
    # A tier inherits the gates of the tiers below it.
    model_evaluation_gates: str = Field(default="")
    # Region this deployment runs in. Tenants pinned to another region are refused.
    region: str = Field(default="")

    # --- Behavioural drift monitoring (worker) ---
    drift_check_interval_seconds: int = Field(default=3600)  # 0 = off
    drift_window_hours: float = Field(default=24)
    drift_baseline_days: float = Field(default=7)
    drift_min_events: int = Field(default=30)
    drift_jsd_threshold: float = Field(default=0.3)
    drift_rate_threshold: float = Field(default=0.2)
    # Output quality: mean score may fall this far (scores are 0..1) before it
    # counts as drift, given at least this many scores in each period.
    drift_quality_threshold: float = Field(default=0.1)
    drift_quality_min_samples: int = Field(default=20)

    # --- Workflow ---
    step_max_retries: int = Field(default=3)
    step_retry_base_seconds: float = Field(default=0.2)
    planner: str = Field(default="deterministic")  # deterministic | rule_based
    router_weights: str = Field(default="capability:0.30,cost:0.15,latency:0.10,risk:0.15,policy:0.15,availability:0.10,history:0.05")
    task_lease_seconds: int = Field(default=60)  # worker reclaims executing tasks with older heartbeats

    # --- Signing keys (Ed25519, base64 32-byte seeds) ---
    ledger_signing_key_b64: str | None = Field(default=None)  # ephemeral if absent (dev only)
    # Retired ledger PUBLIC keys (base64, comma-separated) kept for verifying old entries.
    ledger_verify_keys_b64: str = Field(default="")
    delegation_signing_key_b64: str | None = Field(default=None)  # ephemeral if absent (dev only)

    # --- Audit evidence ---
    # 32-byte base64 master key wrapping per-tenant data keys for the encrypted
    # audit payload store. Ephemeral if absent (dev only: payloads unreadable after restart).
    data_encryption_key_b64: str | None = Field(default=None)
    audit_payload_retention_days: int = Field(default=0)  # 0 = keep until erased
    audit_checkpoint_dir: str | None = Field(default=None)  # mount WORM / object-lock storage here
    audit_checkpoint_webhook_url: str | None = Field(default=None)  # e.g. SIEM HTTP collector
    audit_checkpoint_interval_seconds: int = Field(default=300)
    # RFC 3161 Time-Stamping Authority for checkpoints, and the PEM bundle of
    # TSA certificates (or their issuing CA) that are trusted.
    tsa_url: str | None = Field(default=None)
    tsa_cert_file: str | None = Field(default=None)
    # Optional CRL(s) for the TSA certificate's issuer (PEM or DER); you keep it current.
    tsa_crl_file: str | None = Field(default=None)
    # Fetch the TSA certificate's OCSP status with each token and keep it with
    # the checkpoint. The responder comes from the certificate unless set here.
    tsa_ocsp: bool = Field(default=False)
    tsa_ocsp_url: str | None = Field(default=None)
    event_retention_days: int = Field(default=0)  # 0 = keep
    # If the ledger cannot be written on a denial path, the record is spooled
    # here and replayed into the ledger once it is writable again.
    audit_spool_dir: str | None = Field(default=None)  # default: <tmp>/acp-audit-spool

    # --- Redaction ---
    redaction_strict: bool = Field(default=False)  # allow-list mode for the event log
    redaction_public_keys: str = Field(default="")
    redaction_extra_patterns: str = Field(default="")  # "email,phone"
    redaction_detector: str = Field(default="")  # "package.module:function"

    # --- Transport security for the API listener (mTLS between components) ---
    tls_cert_file: str = Field(default="")
    tls_key_file: str = Field(default="")
    tls_client_ca_file: str = Field(default="")  # verify client certificates against this CA
    tls_require_client_cert: bool = Field(default=False)
    # True when a mesh or ingress terminates TLS in front of the API.
    tls_terminated_upstream: bool = Field(default=False)
    # Workload identity: a client certificate that is an X.509-SVID in this
    # trust domain authenticates as the mapped tenant and role. JSON map:
    #   {"spiffe://corp.example/ns/agents/sa/planner": {"tenant": "t1", "role": "agent_operator"}}
    spiffe_trust_domain: str = Field(default="")
    spiffe_id_map: str = Field(default="")

    # --- SCIM 2.0 provisioning ---
    # When enforced, SSO (OIDC and SAML) users must be provisioned and active.
    scim_enforced: bool = Field(default=False)
    scim_group_role_map: str = Field(default="")  # "IdP Group=role,Other=role"

    # --- SAML 2.0 service provider (IdP-initiated Web SSO, signed assertions) ---
    saml_idp_entity_id: str = Field(default="")
    saml_idp_cert_file: str = Field(default="")  # PEM, one or more pinned signing certificates
    saml_sp_entity_id: str = Field(default="")
    saml_acs_url: str = Field(default="")
    # SP-initiated sign-on: where GET /sso/saml/login sends the browser.
    saml_idp_sso_url: str = Field(default="")
    # False: only responses to a request this service issued are accepted.
    saml_allow_unsolicited: bool = Field(default=True)
    saml_request_ttl_seconds: int = Field(default=300)
    # The service provider's own RSA key and certificate (PEM): decrypts
    # encrypted assertions and signs logout messages. Optional.
    saml_sp_key_file: str = Field(default="")
    saml_sp_cert_file: str = Field(default="")
    # Single logout: where the IdP sends LogoutRequests (default: the ACS URL
    # with /acs replaced by /slo) and where this service sends its own.
    saml_slo_url: str = Field(default="")
    saml_idp_slo_url: str = Field(default="")
    saml_tenant_attribute: str = Field(default="tenant")
    saml_roles_attribute: str = Field(default="roles")
    saml_role_map: str = Field(default="")
    saml_default_tenant: str = Field(default="")
    saml_session_minutes: int = Field(default=60)
    saml_clock_skew_seconds: int = Field(default=60)

    # --- Models (mock by default) ---
    default_model_provider: str = Field(default="mock")
    default_model: str = Field(default="mock-llm-1")

    version: str = Field(default="0.3.0")

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in ("production", "prod")

    def approvals_required(self, risk_level: str) -> int:
        for part in self.approvals_required_by_risk.split(","):
            if ":" in part:
                level, _, n = part.partition(":")
                if level.strip().lower() == (risk_level or "").lower():
                    return max(1, int(n))
        return 1


settings = Settings()
