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
| Credential brokering | Agents never see secrets; the broker (Vault KV v2, or a dynamic secret) attaches them server-side per call. | `tests/unit/test_services.py` |
| Emergency stop | Global, tenant and agent kill switches checked before every tool call. | `tests/security/test_governance_hardening.py` |
| Unsafe configuration is refused | `ACP_ENVIRONMENT=production` will not start with a default key, SQLite, ephemeral signing keys, no OPA, the env secret broker, no checkpoint sink, or a database role that bypasses RLS. | `tests/security/test_identity.py` |

## Added in 0.3

| Property | Mechanism | Tests |
|---|---|---|
| Keys outside the service | `ACP_SIGNER_BACKEND=vault-transit`: ledger, seal and token signatures are made by Vault Transit; data keys are wrapped by Vault. Ed25519 or ECDSA P-256. | `tests/unit/test_crypto.py`, `tests/integration/test_vault_real.py` |
| Trusted time on checkpoints | RFC 3161 tokens from a pinned timestamp authority, verified offline by `acp-audit-verify`. | `tests/unit/test_timestamp.py` |
| Sealed and shadow policy | Tenant policy bundles are sealed; a candidate bundle (or a second OPA) is evaluated without being enforced and divergences are reported. | `tests/security/test_operational_hardening.py` |
| Approval delegation and escalation | Time-boxed, risk-capped delegation of approval authority; unanswered approvals are escalated. | same |
| Step approvals bind to the action | A mid-run approval carries the hash of the step's tool and arguments. | same |
| Denials are never lost | If the ledger cannot be written while denying a request, the record goes to a local spool and is replayed. | same |
| Shared login throttle | Failed authentications are counted in the database across replicas. | same, `tests/integration/test_postgres.py` |
| One-call dynamic credentials | Vault mints a credential for a single tool call and the lease is revoked when it returns. | `tests/integration/test_vault_real.py` |
| Tool egress and isolation | HTTP tools reach only allow-listed hosts (no private addresses, no redirects); code tools run in a subprocess with no inherited environment, resource limits and no network. | `tests/security/test_tool_runtime.py` |
| Model inventory, residency, drift | Agents run only on models approved by a second person; tenants pinned to a region are refused elsewhere; behavioural drift is recorded. | `tests/security/test_models_residency.py` |
| SAML and SCIM | Signed-assertion SSO against pinned certificates; SCIM provisioning; deprovisioning revokes access at once. | `tests/security/test_sso_scim.py` |
| Mutual TLS | The API listener can require client certificates; OPA and Vault clients present theirs. | `tests/security/test_mtls.py` |
| Workload identity | A client certificate that is a SPIFFE X.509-SVID in the configured trust domain authenticates as the tenant and role mapped to its ID; no API key. | `tests/security/test_mtls.py` |
| Keys in AWS KMS | `ACP_SIGNER_BACKEND=aws-kms`: signatures are made by an asymmetric KMS key and data keys are wrapped by a KMS key. | `tests/unit/test_aws_kms.py` |
| SAML logout and encryption | IdP-initiated single logout revokes the user's sessions; encrypted assertions (AES-GCM under RSA-OAEP) are accepted and must still be signed. | `tests/security/test_sso_scim.py` |
| SCIM filters and bulk | Full RFC 7644 filter grammar; Bulk with `bulkId` references, each operation in its own savepoint. | same |
| Revocation proof for trusted time | The timestamp authority certificate's OCSP response is fetched with each token, stored with the checkpoint and verified offline. | `tests/unit/test_timestamp.py` |
| Output-quality monitoring | Quality scores recorded against an agent are ledger entries; a fall against the agent's baseline is a drift signal. | `tests/security/test_models_residency.py` |

## Limits you should know about

- **No third-party security assessment or certification** (penetration test,
  SOC 2, ISO 27001) has been performed, and the control mapping has not been
  reviewed by an auditor. Only you can commission these.
  `docs/security/assessment-readiness.md` lists what an assessor will need.
- **SAML** was tested against this repository's own test identity provider and
  hostile variants of its messages, not against a commercial IdP. That
  includes encrypted assertions and single logout. It does not sign its
  AuthnRequests, and logout is over the POST binding only (no SOAP back
  channel). Have it reviewed before relying on it; OIDC remains the
  better-trodden path.
- **Trusted timestamps** are trusted by pinning the authority's certificate.
  Revocation is checked against CRLs you supply (`ACP_TSA_CRL_FILE`,
  `acp-audit-verify --tsa-crl`), which nothing fetches for you, or by OCSP
  (`ACP_TSA_OCSP=true`), which is fetched with each token. If the responder
  cannot be reached the token is kept without a proof and an error is logged;
  `acp-audit-verify --require-tsa-ocsp` refuses such checkpoints. The OCSP code
  was tested against a responder built in the tests, not a public authority's.
- **Tool sandbox** is process-level (separate process, empty environment,
  rlimits, network namespace). It is not a microVM. For untrusted code set a
  sandboxed `runtimeClassName` (gVisor, Kata) as well.
- **HTTP and MCP tool egress** connects to the address that passed the check,
  so DNS rebinding is not usable against it. The network policy is still the
  control for anything that does not go through the tool runtime (sandboxed
  code that is allowed network access, for example).
- **MCP** support is a client for `tools/call` over Streamable HTTP, tested
  against this repository's own fake server, not against third-party MCP
  servers. A tool's result is untrusted text: pinning the definition stops a
  changed description, not a malicious answer.
- **Policy packs** (PCI DSS, HIPAA, SOX, EU AI Act) enforce what you declare in
  tool metadata and tenant policy. They are a starting point written by the
  authors, not a legal interpretation, and a tool that is mislabelled is not
  caught.
- **Redaction** of free text is pattern-based and best effort. Use strict mode
  (allow-list) for the plaintext event log, mark sensitive fields with
  `x-sensitive`, and plug a detector in for your data types.
- **FIPS**: a FIPS image and an approved-algorithm path exist; nothing has been
  run on a FIPS-mode host or assessed. See `docs/deployment/fips.md`.
- **Residency** is enforced at the control plane (which deployment serves a
  tenant, which models and HTTP tools it may use). Where your database and
  backups physically live is your infrastructure's job.
- **Drift monitoring** watches behaviour (tool use, denial and failure rates)
  and the quality scores you send it. The control plane does not judge output
  itself: without a reviewer, evaluator or suite posting scores to
  `POST /api/v1/agents/{id}/quality`, quality is not monitored.
- **Evaluation gates** check that recorded results meet your thresholds. The
  control plane does not run the evaluation or judge its quality.
- **AWS KMS** is the only cloud KMS with an adapter (use Vault for others). It
  was tested against the published request-signing vector and a KMS emulation
  in this repository, never against AWS. Try it in a non-production account
  first.
- **SPIFFE** identity is read from a certificate the TLS listener has already
  verified against `ACP_TLS_CLIENT_CA_FILE`. There is no Workload API client:
  rotating the trust bundle means replacing that file and restarting, and
  federation between trust domains is not supported. It was tested with
  certificates made in the tests, not with SPIRE. It needs the service to
  terminate TLS itself; behind a mesh that terminates TLS it does not apply.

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
