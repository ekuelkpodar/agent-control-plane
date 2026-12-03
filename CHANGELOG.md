# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and versioning follows [Semantic Versioning](https://semver.org/).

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
