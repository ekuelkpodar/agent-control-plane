# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and versioning follows [Semantic Versioning](https://semver.org/).

## [0.3.0] — Enterprise controls

Implements the items the 0.2.0 report listed as partly done, not implemented
or unverified. `SECURITY.md` ("Limits you should know about") lists what is
still not covered.

### Upgrade notes
- From 0.2: `alembic upgrade head`, then `acp-admin reseal` once. Stored policy
  bundles are refused until sealed.
- From 0.1: `acp-admin upgrade-from-0.1` imports a 0.1 database and keeps its
  ledger as a verifiable archive anchored in the new chain. Ledgers and
  databases from 0.1 no longer have to be recreated.
- Approval requests that still send `decided_by` are accepted; the field is
  ignored.
- Production now requires TLS on the API listener or
  `ACP_TLS_TERMINATED_UPSTREAM=true`, and an approved model for every agent.
- The image starts with `python -m acp.api`.

### Added
- Key custody: Vault Transit signer and key wrapper; ECDSA P-256 as an
  alternative to Ed25519; AES-256-GCM envelope encryption.
- RFC 3161 trusted timestamps on audit checkpoints, verified offline, with
  optional CRL checking of the authority's certificate.
- Sealed tenant policy bundles; shadow bundles and a shadow OPA with a
  divergence report.
- Approval delegation and escalation; step approvals bound to the action hash.
- Audit spool for denials when the ledger is unavailable; database-backed
  failed-login throttle; strict (allow-list) redaction and a detector hook.
- Vault dynamic secrets with lease revocation; HTTP tool runtime with egress
  allow-list; sandboxed subprocess tool runtime.
- Model inventory with independent approval; tenant region pinning; agent
  drift monitoring.
- SAML 2.0 service provider (IdP- and SP-initiated); SCIM 2.0 Users and
  Groups; `identity_provisioner` role.
- Regulatory policy packs for OPA (PCI DSS, HIPAA, SOX, EU AI Act), enabled
  per tenant.
- MCP tool runtime (Streamable HTTP, `tools/call`) with definition pinning.
- Evaluation gates on model approval.
- Qualification kit (`scripts/validation_kit.py`) and fault-injection tests.
- TLS and mutual TLS on the API listener; client certificates to OPA and Vault.
- Helm chart; FIPS image (`Dockerfile.fips`) and `acp-admin fips-check`;
  air-gap bundle scripts; `scripts/smoke_test.py`.
- Workload identity: SPIFFE X.509-SVID client certificates mapped to a tenant
  and role (`ACP_SPIFFE_TRUST_DOMAIN`, `ACP_SPIFFE_ID_MAP`).
- AWS KMS signer and data-key wrapper (`ACP_SIGNER_BACKEND=aws-kms`), with
  static or web-identity credentials and no SDK dependency.
- SAML single logout (IdP- and SP-initiated) and encrypted assertions.
- SCIM filter grammar per RFC 7644 and the Bulk endpoint.
- OCSP proofs for the timestamp authority's certificate, stored with each
  checkpoint (`ACP_TSA_OCSP`, `acp-audit-verify --require-tsa-ocsp`).
- Output-quality monitoring: `POST /api/v1/agents/{id}/quality`; a fall in
  quality is a drift signal.
- Migration `0003_enterprise_controls`.

### Fixed
- A failed tool call rolled back its own `ToolFailed` audit entry and refund.
- Sandbox limits were applied with `preexec_fn`, which can deadlock a
  multi-threaded server.
- Database guards failed on a fresh `alembic upgrade head` once the models
  described tables newer than the guard migration.
- HTTP tools resolved the hostname again after the egress check; they now
  connect to the checked address.
- An event bus outage failed the request that produced the event; the event
  now stays in the outbox for the worker.
- Expired SAML replay-cache rows were never removed.
- The base image carried a fixable high-severity OS advisory; images now apply
  distribution security updates at build.

### Verified in CI (see the `ci` workflow)
Tests against real OPA (including the policy packs), PostgreSQL 16 and Vault
(Transit, KV, database dynamic credentials); the image build and scan; a Helm
install into a kind cluster followed by the smoke test, the qualification
protocol and checks that the chart's network policies block what they should;
the air-gap bundle round trip; the FIPS image build; a rehearsal of the
release build (SBOM and provenance attestations, signing and verification
against a registry inside the job, with a throwaway key). Not run: the release
workflow itself (needs a version tag), so keyless signing and the GitHub
attestation are unexercised.

## [0.2.0] — Regulated-environment hardening

Implements the findings of `docs/research/regulated-enterprise-readiness.md`.

### Breaking
- Identity comes from the credential. `X-Role` and `X-Principal` are ignored;
  `X-Tenant-ID` is honored only for the bootstrap key. Mint per-principal keys
  with `POST /api/v1/api-keys` or configure OIDC.
- Approval decisions no longer accept `decided_by`; the approver is the caller,
  and requesters cannot approve their own requests.
- Delegation tokens are EdDSA (was HS256 with a shared secret);
  `ACP_JWT_SECRET` is gone, replaced by `ACP_DELEGATION_SIGNING_KEY_B64`.
- Audit entry hash format v2 (tenant sequence, key ID). Ledgers written by
  0.1 do not verify under 0.2; start a new ledger.
- `ACP_ENVIRONMENT=production` refuses to start with insecure settings.
- The initial Alembic migration is now explicit DDL; recreate 0.1 databases.

### Added
- Per-principal API keys, OIDC bearer tokens, permission guard on every route,
  failed-auth throttling, `GET /whoami`.
- Postgres row-level security, append-only ledger triggers, non-owner
  application role (`infrastructure/postgres/roles.sql`).
- Audit: gapless per-tenant sequence, signed chain head, key IDs and rotation,
  external signed checkpoints, encrypted evidence store with erasure and legal
  hold, NDJSON export, offline verifier `acp-audit-verify`.
- Approvals: N-of-M, action-hash binding, single-use approval for direct tool
  invocation.
- Agent validation by a second person; registry integrity seals; tool argument
  schema validation; global/tenant/agent kill switches.
- Vault KV v2 secret broker; async task execution and stale-task recovery in
  the worker; budget row locking with charge-at-authorization.
- Hash-pinned `requirements.lock`; CI: dependency audit, SAST, SBOM, image
  scan, Postgres and OPA integration tests; signed release images.
- Kubernetes: worker, OPA sidecar, migration job, NetworkPolicies, PDB,
  checkpoint volume, backup CronJob.

### Fixed
- OPA adapter queried the package root and received the default deny for
  every request; it now queries the bundle's `result` rule.
- `DATABASE_URL`, `REDIS_URL`, `OPA_URL` in compose/Kubernetes/CI were ignored
  (only `ACP_`-prefixed names were read).
- Dockerfile and compose referenced a `policies/` directory that does not exist.
- Budget checks could be raced past the limit; ledger appends could fork the
  chain under concurrent writers.

## [Unreleased] — v0.1.0 (MVP)

First public release of the Agent Control Plane open core.

### Added
- Agent registry: register, version, deprecate, revoke agents (`POST /api/v1/agents`).
- Tool registry: register tools with JSON schema + risk classification
  (`POST /api/v1/tools`).
- Task API: create tasks with goals and inputs; explicit task state machine
  (`POST /api/v1/tasks`, `GET /api/v1/tasks/{id}`, `POST /api/v1/tasks/{id}/execute`).
- Rule-based planner with strategy interface; capability/cost/policy-aware
  agent+model router (route, don't proxy).
- Policy engine: `allow` / `deny` / `require_approval` / `allow_with_constraints`
  decisions; platform guardrails > tenant policies > task constraints;
  deny-by-default; OPA/Rego PDP behind `PolicyEngine` interface with minimal
  built-in evaluator for local dev (not production).
- Deterministic risk engine (risk score, level, reasons) with hard approval
  triggers; hybrid model-based refinement hooks.
- Human approval state machine: requested → approved / rejected / expired;
  approval timeout = deny; evidence-based approval payloads.
- MVP durable runner: Postgres-backed task execution with retries, backoff,
  idempotency keys, heartbeats, pause/resume for approvals.
- Budget envelopes + cost records per task/agent/tenant; hard deny at 100%.
- Append-only audit ledger: hash-chained, Ed25519-signed entries; every
  policy decision, approval, and tool call recorded.
- Multi-tenancy: `X-Tenant-ID` header scoping; tenant-scoped registries,
  policies, budgets, audit chains.
- OpenTelemetry instrumentation (traces, metrics, logs) with decision
  provenance attributes (`acp.*`); Prometheus/Grafana ready.
- Reference local runtime + mock tool executor for demos.
- `docker compose up` dev stack: Postgres 16, Redis 7, API, worker,
  optional OPA sidecar.
- Read-only status dashboard at `/dashboard`.
- Logistics end-to-end example (`examples/logistics-agent/`).

### Security
- Fail-closed defaults everywhere: governance rail unreachable = deny
  high-risk, queue low-risk for re-adjudication.
- Agents hold no ambient credentials; delegation tokens are scoped,
  short-lived, task-bound, downward-narrowing only.
- Credential brokering: agents invoke tools through the control plane;
  secrets never enter agent context.

[Unreleased]: https://github.com/ekuekpodar/agent-control-plane/compare/v0.0.0...HEAD
