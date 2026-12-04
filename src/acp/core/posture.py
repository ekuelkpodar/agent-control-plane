"""Startup security posture.

In ``ACP_ENVIRONMENT=production`` the service refuses to start while any
development default is in effect. In development the same findings are logged
as warnings so the gap between a demo and a governed deployment is visible.
"""

from __future__ import annotations

import logging
import os

from acp.core.config import DEFAULT_DEV_API_KEY, Settings

log = logging.getLogger(__name__)


class InsecureConfiguration(RuntimeError):
    pass


def findings(settings: Settings, *, component: str = "api") -> list[str]:
    s = settings
    out: list[str] = []
    if s.database_url.startswith("sqlite"):
        out.append("database is SQLite; set ACP_DATABASE_URL (or DATABASE_URL) to Postgres")
    if s.bootstrap_key_enabled and (s.api_key == DEFAULT_DEV_API_KEY or len(s.api_key) < 24):
        out.append("bootstrap API key is the default or shorter than 24 characters; "
                   "set a strong ACP_API_KEY or ACP_BOOTSTRAP_KEY_ENABLED=false")
    backend = (s.signer_backend or "local").lower()
    transit = backend == "vault-transit"
    if backend == "aws-kms":
        if not s.aws_kms_region:
            out.append("ACP_SIGNER_BACKEND=aws-kms but ACP_AWS_KMS_REGION is not set")
        if not s.ledger_kms_key_id:
            out.append("ACP_SIGNER_BACKEND=aws-kms but ACP_LEDGER_KMS_KEY_ID is not set")
        if not s.delegation_kms_key_id:
            out.append("ACP_SIGNER_BACKEND=aws-kms but ACP_DELEGATION_KMS_KEY_ID is not set")
    elif transit:
        if not s.ledger_transit_key:
            out.append("ACP_SIGNER_BACKEND=vault-transit but ACP_LEDGER_TRANSIT_KEY is not set")
        if not s.delegation_transit_key:
            out.append("ACP_SIGNER_BACKEND=vault-transit but ACP_DELEGATION_TRANSIT_KEY is not set")
    else:
        if not s.ledger_signing_key_b64:
            out.append("ACP_LEDGER_SIGNING_KEY_B64 is not set (audit signatures would be ephemeral)")
        if not s.delegation_signing_key_b64:
            out.append("ACP_DELEGATION_SIGNING_KEY_B64 is not set (delegation keys would be ephemeral)")
    if not (s.data_encryption_key_b64 or s.data_encryption_transit_key
            or s.data_encryption_kms_key_id):
        out.append("ACP_DATA_ENCRYPTION_KEY_B64 is not set (audit evidence would be unreadable after restart)")
    if s.fips_mode:
        from acp.core.crypto import fips_enabled

        if not fips_enabled():
            out.append("ACP_FIPS_MODE is set but OpenSSL is not running a FIPS provider "
                       "(see docs/deployment/fips.md)")
    if os.environ.get("ACP_JWT_SECRET"):
        out.append("ACP_JWT_SECRET is set but no longer used: delegation tokens are EdDSA-signed. "
                   "Remove it and set ACP_DELEGATION_SIGNING_KEY_B64 (or a Vault transit key)")
    if component == "api" and not (s.tls_cert_file and s.tls_key_file) \
            and not s.tls_terminated_upstream:
        out.append("the API listener has no TLS: set ACP_TLS_CERT_FILE and ACP_TLS_KEY_FILE, or "
                   "ACP_TLS_TERMINATED_UPSTREAM=true when a mesh or ingress terminates TLS")
    if not s.opa_url:
        out.append("ACP_OPA_URL is not set; the built-in policy evaluator is not production authorization")
    if (s.secret_broker or "env").lower() == "env":
        out.append("ACP_SECRET_BROKER=env is development only; use 'vault' or 'none'")
    if not (s.audit_checkpoint_dir or s.audit_checkpoint_webhook_url):
        out.append("no audit checkpoint sink (ACP_AUDIT_CHECKPOINT_DIR or "
                   "ACP_AUDIT_CHECKPOINT_WEBHOOK_URL); truncation by a database admin would go undetected")
    return out


def db_findings(settings: Settings, engine, *, component: str = "api") -> list[str]:
    from acp.db.guards import rls_effective

    out: list[str] = []
    try:
        with engine.connect() as conn:
            effective = rls_effective(conn)
    except Exception as exc:
        return [f"could not inspect database role for row-level security: {exc}"]
    if component == "api" and effective is False:
        out.append("row-level security does not constrain the API's database role "
                   "(it owns the tables or has BYPASSRLS); connect as a non-owner role, "
                   "see infrastructure/postgres/roles.sql")
    return out


def enforce(settings: Settings, engine=None, *, component: str = "api") -> list[str]:
    problems = findings(settings, component=component)
    if engine is not None and not settings.database_url.startswith("sqlite"):
        problems += db_findings(settings, engine, component=component)
    if not problems:
        log.info("security posture: OK (%s, environment=%s)", component, settings.environment)
        return problems
    if settings.is_production:
        raise InsecureConfiguration(
            "refusing to start in production with an insecure configuration:\n  - "
            + "\n  - ".join(problems))
    for p in problems:
        log.warning("security posture (development): %s", p)
    return problems
