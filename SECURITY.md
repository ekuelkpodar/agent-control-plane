# Security Policy

## Reporting a vulnerability

**Do not open a public issue for a suspected vulnerability.** Open a private
GitHub Security Advisory on this repository. Include a description and impact,
steps to reproduce, and any relevant logs or audit entries. We aim to
acknowledge within 3 business days and give a remediation timeline within 10.

## Security boundaries

Untrusted by default: everything an LLM produces (tool arguments, plans,
summaries), tool outputs, MCP responses, web/RAG content, memory contents,
inter-agent messages, and agent runtime processes. **The model is never the
security boundary**: every property below is enforced by the control plane.

## What is enforced (and where it is tested)

| Property | Mechanism | Tests |
|---|---|---|
| Identity is verified, never asserted | Per-principal hashed API keys and OIDC bearer tokens; tenant and role come from the credential. `X-Role` / `X-Principal` are ignored; `X-Tenant-ID` is honored only for the bootstrap key. Failed-auth throttling. | `tests/security/test_identity.py` |
| Every route is permission-checked | `require(permission)` guard on every `/api/v1` route; denials are audited. | `tests/security/test_identity.py` |
| Tenant isolation below the application | Postgres row-level security on every tenant table; the API connects as a non-owner role. | `tests/integration/test_postgres.py` |
| Separation of duties | The approver is the authenticated caller; requesters cannot approve their own request; N-of-M distinct approvers per risk level; an agent's creator cannot validate it. | `tests/security/test_governance_hardening.py` |
| Approvals bind to the action | Approval carries a hash of the exact tool, agent and arguments; single use. | same |
| Fail closed | Policy engine unreachable, approval timeout, budget exhaustion, unknown delegation, schema-invalid arguments, engaged kill switch: all deny. | same, `tests/integration/test_opa.py` |
| Tamper-evident audit | Per-tenant hash chain with gapless sequence numbers, Ed25519 signatures with key IDs, a signed chain head, append-only database triggers, and signed checkpoints published outside the database. Offline verifier: `acp-audit-verify`. | `tests/unit/test_audit.py`, `tests/integration/test_postgres.py` |
| Audit evidence is confidential and erasable | Full payloads are envelope-encrypted with a per-tenant key in a separate store; the chain holds redacted data and a digest, so erasure does not break verification. Legal hold blocks erasure. | `tests/unit/test_audit.py` |
| Registry integrity | Agent and tool definitions are sealed with a signature that is verified before every invocation. | `tests/security/test_governance_hardening.py` |
| Credential brokering | Agents never see secrets; the broker (Vault KV v2) attaches them server-side per call. | `tests/unit/test_services.py` |
| Emergency stop | Global, tenant and agent kill switches checked before every tool call. | `tests/security/test_governance_hardening.py` |
| Unsafe configuration is refused | `ACP_ENVIRONMENT=production` will not start with a default key, SQLite, ephemeral signing keys, no OPA, the env secret broker, no checkpoint sink, or a database role that bypasses RLS. | `tests/security/test_identity.py` |

## What is NOT provided

- **No third-party security assessment or certification** (pen test, SOC 2,
  ISO 27001) has been performed. Commission one before regulated production use.
- **Keys are read from the environment**, not from a KMS/HSM. `Ed25519Signer`
  is the seam for an adapter; none ships.
- **Checkpoints carry no trusted timestamp** (RFC 3161). Their value depends on
  the sink being storage the database administrators cannot rewrite.
- **Sandboxing**: the local tool runtime is unprivileged but not isolated in a
  microVM. Run untrusted tools behind gVisor/Firecracker-class isolation.
- **Failed-auth throttling is per process**, not shared across replicas. Put a
  rate limiter at the ingress as well.
- **No SAML or SCIM**; human SSO is OIDC only. No FIPS-validated build, no
  data-residency controls, no workload identity (SPIFFE).
- **Vault support is KV v2 static secrets**; no dynamic secrets or leases.
- **Mid-run step approvals** are bound to the task and step rather than to a
  hash of the step's arguments (plan approvals and direct invocations are bound
  to the action hash).

See `docs/compliance/control-mapping.md` for the split between what the
software enforces and what the operator must do, and
`docs/deployment/production.md` for the hardened deployment procedure.

## Supply chain

- Runtime dependencies are pinned with hashes (`requirements.lock`); the image
  installs with `--require-hashes`.
- CI blocks on: `pip-audit` (known vulnerabilities), `bandit` (SAST),
  gitleaks (secrets), Trivy (image CRITICAL/HIGH). A CycloneDX SBOM is produced
  on every run.
- Release images are signed with cosign (keyless) and carry build provenance
  (`.github/workflows/release.yml`). Verify before deploying.
