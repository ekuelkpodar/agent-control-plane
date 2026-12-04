# Regulated-enterprise readiness: audit and improvement plan

*Date: 2026-12-03. Scope: this repository at commit `895283b` (v0.1.0 MVP),
assessed against what banks, insurers, healthcare, life-sciences and
public-sector buyers must evidence before an agent control plane can govern
production workloads.*

> **Update:** the findings below describe v0.1. Section 9 records what v0.2.0
> changed, what is still open, and what could not be verified.

## 1. Bottom line

The architecture is the right shape for regulated use: decisions are separated
from execution, tool calls pass through one choke point, policy fails closed,
risk scoring has a deterministic floor a model can only raise, and every
decision lands in a per-tenant hash-chained ledger. Those are the properties
regulators are now asking for by name.

The implementation is not yet deployable in a regulated environment, and the
gap is larger than the README, `SECURITY.md` and roadmap suggest. Three things
stand between this repo and a first regulated pilot:

1. **There is no real identity.** One shared API key authenticates every
   caller; tenant, user and role are whatever the caller types into headers.
   Every other control (RBAC, tenant isolation, approvals, audit attribution)
   rests on that and therefore does not hold.
2. **The audit trail is tamper-evident only against a weak attacker.** It
   detects edits in the middle of the chain but not truncation, cannot be
   verified independently of the service that wrote it, and records digests
   rather than the content an examiner would need to reconstruct an event.
3. **The shipped deployment artifacts do not run the governed configuration.**
   The documented environment variables are ignored, the container image does
   not build, and OPA starts without policies.

None of these needs an architectural change. Section 6 gives a sequenced plan;
the first phase is roughly two to four weeks of work and closes every
critical finding.

## 2. How this was assessed

- Read all of `src/acp` (about 4,000 lines), the deployment artifacts, CI and
  the existing research and security documents.
- Ran the test suite: 81 tests pass.
- Wrote a proof-of-concept against the real FastAPI app (in-process test
  client, SQLite) to confirm the identity, configuration and audit findings.
  Findings marked **confirmed** were reproduced that way. Findings marked
  **by inspection** come from reading the code or config and were not executed
  (no Postgres, OPA or Docker build was run).
- Checked the current state of the regulations with web searches on
  2026-12-03. Most results were law-firm and vendor commentary, not primary
  texts; section 8 lists what to verify before relying on a date.

## 3. Findings

Severity is relative to regulated production use, not to an MVP demo.

### 3.1 Critical: identity, authorization and separation of duties

| # | Finding | Evidence | Status |
|---|---|---|---|
| C1 | Role is self-asserted. Any holder of the API key sends `X-Role: platform_admin` and gets it. | `src/acp/api/middleware.py:50` | Confirmed |
| C2 | Tenant is self-asserted. The same key reads any tenant's audit log, tasks and agents by changing `X-Tenant-ID`. Postgres RLS is described in docs but no RLS DDL exists anywhere in the repo. | `middleware.py:46`, `src/acp/db/models.py:4` | Confirmed |
| C3 | RBAC is enforced on exactly one operation (deciding approvals). A `viewer` can register a critical financial tool, create and activate an agent, invoke tools and cancel tasks. | `role_allows` is only called from `src/acp/api/routers/approvals.py:24` | Confirmed |
| C4 | Approver identity is free text from the request body. The caller who requested an action can approve it and record any name as the approver; the ledger then attributes the approval to that name. No requester-is-not-approver check, no multi-person approval. | `routers/approvals.py:60-63` | Confirmed (approval recorded as `cfo@bank.example`) |
| C5 | Delegation tokens are signed with a hardcoded HS256 secret. `Settings` has no `delegation_signing_secret` field, so setting the environment variable has no effect and every deployment uses `dev-delegation-secret-change-me`. | `src/acp/core/container.py:76` | Confirmed |
| C6 | Delegation is circular. The server mints the token and validates it in the same request, with `sub` taken from the `X-Principal` header. It proves nothing about a human having delegated authority. Revocation is an in-memory set, lost on restart and not shared between the two API replicas. | `routers/tools.py:86-95`, `container.py:47` | By inspection |
| C7 | API key comparison is not constant-time, the key has a well-known default, and there is no rate limiting or lockout. | `middleware.py:44`, `src/acp/core/config.py:17` | By inspection |

Taken together: anyone with network access and the one shared key can create
a money-moving tool, grant it to an agent, trigger it, approve it as someone
else, and the ledger will faithfully record the forged attribution.

### 3.2 Critical: audit integrity and evidentiary value

| # | Finding | Evidence | Status |
|---|---|---|---|
| A1 | Truncation is undetectable. Deleting the newest entries leaves a valid chain; `verify` returns `ok: true`. There is no stored chain head, entry count or external anchor. | `src/acp/governance/audit.py:111-173` | Confirmed |
| A2 | Append-only is a convention. No database trigger, grant or WORM storage prevents `UPDATE`/`DELETE` on `audit_entries`; the application's own database role can rewrite it. | `alembic/versions/0001_initial.py` | By inspection |
| A3 | The writer holds the signing key, so a compromised service or operator can re-sign a rewritten chain. Without `ACP_LEDGER_SIGNING_KEY_B64` the key is ephemeral and old entries fail verification after a restart; with two replicas each would sign with a different key. No key ID is stored per entry, so keys cannot be rotated. | `audit.py:29-38` | By inspection |
| A4 | Entries store a digest of the inputs, not the inputs. An examiner cannot see what arguments an agent passed to a tool, what the plan was, or what the model produced. The digest proves integrity of evidence that is not retained. | `audit.py:81` | By inspection |
| A5 | The recorded policy version does not identify the policy. With OPA it is a hash of the OPA URL; with the built-in engine it is a hash of a constant string. Two different rule sets produce the same "version". | `src/acp/governance/policy.py:38`, `:198` | By inspection |
| A6 | Concurrent appends for one tenant are not serialized. Two transactions can read the same previous hash and fork the chain, which then reports as tampered. Likely under Postgres with two replicas; not reproduced. | `audit.py:46-53` | Inference |
| A7 | Audit failures on the security-violation path are swallowed with a log warning, so a denial can occur with no ledger record. | `src/acp/api/app.py:71` | By inspection |
| A8 | Redaction is a key-name regex plus three token patterns. It will not catch PII or secrets under unlisted keys or in free text (names, card numbers, health data). Events store payloads unredacted. | `src/acp/core/utils.py:14-24` | By inspection |
| A9 | Timestamps are local clock values with no time-source attestation. Time-stamping from a trusted authority is expected for records under SEC 17a-4 style and Part 11 regimes. | `utils.py:33` | By inspection |

### 3.3 High: the deployed configuration is not the governed one

| # | Finding | Evidence | Status |
|---|---|---|---|
| D1 | Settings use the `ACP_` prefix, but `.env.example`, `docker-compose.yml`, CI and the Kubernetes manifests set `DATABASE_URL`, `REDIS_URL` and `OPA_URL`. These are ignored. Following the documented setup runs on a local SQLite file, with the in-process event bus and the built-in non-production policy engine, while Postgres, Redis and OPA sit unused. | `config.py:10`, `.env.example`, `infrastructure/kubernetes/api-deployment.yaml:34-41` | Confirmed (`opa_url` and `redis_url` resolve to `None`) |
| D2 | In Kubernetes the root filesystem is read-only and the default database is `sqlite:///./acp.db`, so with D1 the API pods will fail on first write; if they did not, each replica would have its own database. CI's "Postgres" test job also runs on SQLite for the same reason. | `api-deployment.yaml:71` | By inspection |
| D3 | The image does not build: `COPY policies/` references a directory that does not exist (the Rego file is in `integrations/opa/policies/`). The compose OPA service mounts the same missing path, so OPA would start with no policy and deny everything. | `Dockerfile:34`, `docker-compose.yml:50` | By inspection |
| D4 | The schema is created by `create_all` on startup, and the single Alembic revision also calls `create_all`. There is no real migration history, so schema changes cannot be reviewed, approved or rolled back. | `config.py:14`, `alembic/versions/0001_initial.py` | By inspection |
| D5 | Task execution runs inline in the API request. The "durable" runner does not survive a process crash mid-task without a caller re-invoking it; the worker only relays the outbox. | `src/acp/worker/__main__.py` | By inspection |
| D6 | OPA is called over plain HTTP with no authentication, and the manifests have no NetworkPolicy, no TLS between components, a single-replica Postgres with no backup, and the `latest` image tag. | `policy.py:202`, `infrastructure/kubernetes/` | By inspection |

### 3.4 High: controls documented but not present

`SECURITY.md` and the roadmap describe the following as existing. A regulated
buyer's security review will test each claim, so they should be either
implemented or reworded.

| Claim | Reality |
|---|---|
| "Tool schemas, agent definitions, and policy bundles are versioned and signature-verified at load time" | No signing or verification code exists. |
| "Pinned dependencies" | `pyproject.toml` uses `>=` ranges; there is no lock file. |
| "CI runs dependency auditing" | `pip-audit --desc \|\| true` never fails the build (`.github/workflows/ci.yml:59`). |
| "RLS scoping" | No RLS policies exist; isolation is `WHERE tenant_id =` in application code. |
| "Credential brokering" | Secrets come from process environment variables; the Vault adapter raises `NotImplementedError`. |
| Tool arguments validated against registered JSON schemas | No schema validation is performed at invocation. |
| Budget "hard deny at 100%" | Present, but check-then-spend is not atomic across replicas. |

### 3.5 Medium: gaps a regulated buyer will ask about

- **No model governance.** Only a mock provider exists. There is no model
  inventory, no record of which model version produced which output, no
  prompt/response retention, and no validation or change-control workflow.
- **No data governance.** No data classification on stored fields, no
  retention schedule, no legal hold, no subject-access or erasure path that
  coexists with the immutable ledger, no residency controls, no encryption
  at rest beyond what the database host provides.
- **No operational resilience story.** No backup/restore, RPO/RTO, HA for
  Postgres, load or chaos tests, or documented degraded modes.
- **Kill switch is per task only.** There is no per-agent, per-tenant or
  global stop, and revocation is not shared across replicas.
- **Supply chain.** No SBOM, image signing, provenance attestation, SAST or
  container scan; GitHub Actions are pinned by tag, not commit.
- **The dashboard** keeps the shared API key in `sessionStorage` and has no
  user login.
- **Admin actions are not audited.** Tool registration, for example, writes
  no ledger entry; budget and policy changes should be checked too.

## 4. What regulators require, mapped to this product

Regulated buyers do not buy "compliance"; they buy controls they can evidence
against their own obligations. This is the mapping that matters for an agent
control plane.

| Obligation (source) | What the control plane must provide | State today |
|---|---|---|
| Automatic event logging over the system lifetime; deployer keeps logs at least six months (EU AI Act Arts. 12, 19, 26) | Complete, retained, exportable per-decision records including inputs, outputs, model and policy versions | Partial: decisions logged, content and versions not |
| Effective human oversight, including the ability to stop the system (EU AI Act Art. 14) | Authenticated approvers, evidence shown to them, override and stop at agent/fleet level | Partial: state machine exists; approver identity unverified; stop is per task |
| Accuracy, robustness, cybersecurity (EU AI Act Art. 15) | Hardened enforcement points, tested fail-closed behaviour, resistance to manipulation | Design present; hardening absent |
| Model risk management: inventory, validation, ongoing monitoring, change control (US interagency guidance; PRA SS1/23; MAS AI risk guidelines) | Registry as system of record for agents, models, prompts, tools with owner, risk tier, validation status and approval gates on change | Registry and versions exist; no tiering, validation status or gated promotion |
| Supervision and recordkeeping for agent actions (FINRA 2026 oversight report observations on agents: scope/authority, auditability, human validation, data handling) | Bounded authority per agent, reconstructable action trail, human checkpoints | Intent matches closely; undermined by C1-C6 and A4 |
| Non-rewriteable records or an audit-trail alternative (SEC 17a-4, FINRA 4511) | WORM storage or verifiable audit trail with retention and third-party access | Not met (A1-A3) |
| ICT risk, incident reporting, third-party risk, resilience testing, exit plans (EU DORA) | HA, tested recovery, incident export, documented dependencies, ability to run without the vendor | Not addressed |
| Access control, audit controls, integrity, transmission security; BAAs (HIPAA Security Rule) | Unique user IDs, PHI-safe logging, encryption in transit and at rest | Not met (shared key, weak redaction) |
| Attributable, time-stamped audit trails; electronic signatures; validated systems (FDA 21 CFR Part 11, EU GMP Annex 11) | Signature bound to an authenticated individual with meaning (approve/reject), validation documentation | Not met (C4) |
| Records of processing, minimisation, erasure, safeguards for automated decisions (GDPR Arts. 5, 17, 22, 30, 32) | Erasable payloads separate from immutable integrity records, per-tenant keys, human review hooks | Not addressed |
| Segregation of duties, least privilege, change management, logging (SOC 2, ISO 27001, ISO 42001, NIST 800-53/FedRAMP, PCI DSS) | Real RBAC, four-eyes on sensitive changes, audited admin actions, FIPS-validated crypto for US public sector | Not met |
| Agent-specific threats (OWASP Top 10 for Agentic Applications: goal hijack, tool misuse, identity and privilege abuse, inter-agent communication, rogue agents) | Per-agent identity, scoped short-lived credentials, argument validation, behavioural monitoring, kill switches | Threat model covers them; controls partly stubbed |
| Agent identity and authorization (NIST NCCoE concept paper and October 2026 design tenets: OAuth 2.x, OIDC, SPIFFE, delegated and revocable access, audit) | Standards-based workload identity and delegated tokens | Interfaces anticipate it; implementation is a shared secret |

Two regulatory facts change the sequencing in `ROADMAP.md`:

- The EU's Digital Omnibus has reportedly moved the high-risk obligations for
  Annex III systems from August 2026 to December 2027. That gives a year of
  runway, not a reason to wait: financial buyers are already governed by
  DORA, supervisory model-risk expectations and recordkeeping rules today.
- The US banking agencies reportedly replaced SR 11-7 in April 2026 and put
  generative and agentic AI out of scope pending a separate consultation.
  Banks therefore have no settled rulebook for agents and will fall back on
  the strictest reading of general controls (identity, segregation of duties,
  records). A control plane that makes those demonstrable is what they need.

## 5. Design recommendations

### 5.1 Identity first (closes C1-C7)

- **Humans:** OIDC against the customer's identity provider (Entra ID, Okta,
  Ping), with SAML as a fallback and SCIM for provisioning. Tenant, subject
  and roles come from validated token claims and group mappings, never from
  headers. Require step-up MFA for approvals and policy changes.
- **Services and agents:** per-principal credentials. Short term, hashed
  API keys stored per tenant with scopes, expiry and rotation. Target,
  SPIFFE/SPIRE workload identities or OAuth client credentials with
  sender-constrained tokens (mTLS or DPoP).
- **Authorization:** one enforcement dependency on every route, deny by
  default, with a test that fails if a route lacks a permission declaration.
- **Delegation:** replace HS256 and the shared secret with asymmetric
  signing through a KMS or HSM, published via JWKS. Implement real token
  exchange (RFC 8693) so `sub` is the authenticated user and `act` the agent,
  and persist revocations in the database with a short token lifetime.
- **Tenant isolation:** ship the RLS policies as migrations, set the tenant
  per transaction, run the application as a non-owner role, and add a
  cross-tenant test suite that runs against Postgres.

### 5.2 Approvals that withstand an examiner (closes C4)

- Approver is the authenticated caller. Remove `decided_by` from the request.
- Enforce requester-is-not-approver, and configurable N-of-M approval by
  risk tier and amount.
- Bind the approval to a hash of exactly what was approved (plan, tools,
  arguments, cost), and invalidate it if any of that changes before execution.
- Record what evidence was shown and the approver's stated reason; for
  Part 11 use, capture a re-authentication at signing time.
- Add delegation of approval authority, escalation on timeout, and metrics on
  approval latency and rubber-stamping rates (the oversight has to be
  effective, not just present).

### 5.3 An audit trail that is evidence (closes A1-A9)

- Deny `UPDATE`/`DELETE` on the ledger at the database level (separate
  writer role, triggers), and serialize appends per tenant with an advisory
  lock or a chain-head row.
- Publish signed checkpoints (sequence number plus head hash) on a schedule
  to storage the service cannot rewrite: object-lock/WORM buckets, the
  customer's SIEM, and optionally a transparency log. This is what makes
  truncation and wholesale rewrite detectable.
- Sign through KMS/HSM with a key ID on every entry, support rotation, and
  ship a standalone verifier that an auditor can run offline against an
  export and the public keys.
- Store the content, not only the digest: an encrypted, tenant-keyed payload
  store for inputs, outputs, plans, prompts and model responses, referenced
  by digest from the ledger. Deleting the payload key satisfies erasure while
  the integrity chain stays intact.
- Record the real policy bundle revision and digest, model identifier and
  version, agent version, and tool schema version on every decision.
- Make audit writes transactional with the action they describe; if the
  ledger cannot be written, the action does not happen.
- Add trusted time (RFC 3161 time-stamping) to checkpoints, retention
  schedules per record class, legal hold, and export in formats SIEM and GRC
  tools ingest (OCSF, CEF, syslog).
- Audit every administrative action: registrations, grants, policy, budget
  and role changes, and audit-log reads.

### 5.4 Policy as a controlled artifact

- Make OPA mandatory outside development: refuse to start in a production
  profile with the built-in engine, the default API key, an ephemeral ledger
  key or SQLite.
- Distribute Rego as signed bundles from Git with tests in CI, record the
  bundle revision in each decision, and enable OPA decision logs.
- Add dry-run and shadow evaluation so a policy change can be replayed
  against recent traffic before promotion, and require two-person approval to
  promote.
- Ship baseline policy packs per regime (payments limits, PHI handling,
  segregation of duties) as starting points customers can read and adapt.

### 5.5 Tool gateway hardening

- Validate arguments against the registered JSON schema before policy
  evaluation; reject unknown fields.
- Implement the Vault (and cloud secret manager) broker with dynamic,
  short-lived, per-call credentials; remove the env broker from production
  builds.
- Add egress allowlists per tool, output inspection for sensitive data
  before results return to an agent, and per-agent rate and spend limits.
- Complete the MCP integration with authenticated servers, pinned and signed
  tool definitions, and change detection on tool descriptions.
- Add agent, tenant and global kill switches backed by the database and
  pushed to enforcement points within seconds.

### 5.6 Model and agent lifecycle governance

- Extend the registry into an inventory: owner, business purpose, risk tier,
  data classes handled, validation status, last review date, dependencies.
- Gate activation and version promotion on evaluation results and a recorded
  approval; keep the evaluation evidence with the version.
- Record model provider, model version and parameters for each call; alert
  on provider-side version changes.
- Monitor in production: drift in tool-use patterns, denial and approval
  rates, cost anomalies, with thresholds that can suspend an agent.

### 5.7 Data protection

- Classify every stored field; encrypt sensitive columns with per-tenant
  keys under customer-managed KMS keys (BYOK), with documented rotation.
- TLS everywhere, mTLS between components; FIPS 140-3 validated crypto
  modules as a build option for US public sector.
- Replace regex redaction with structured classification at the tool-schema
  level (fields declared sensitive) plus a DLP pass for free text.
- Region pinning for data and for model calls; retention and deletion jobs
  for memory, events and payloads.

### 5.8 Deployment, resilience and supply chain

- Fix configuration so one set of names works everywhere, and add a startup
  self-check that prints and audits the effective security posture.
- Real Alembic migrations; no `create_all` outside tests.
- Move execution to the worker with leases and crash recovery, or adopt
  Temporal as already planned; make budget and idempotency checks atomic.
- Helm chart with NetworkPolicies, pod security, HA Postgres or managed
  database guidance, backup and restore runbooks, and stated RPO/RTO.
- Lock dependencies with hashes; fail CI on known vulnerabilities; add SAST,
  container scanning, an SBOM, signed images and build provenance (SLSA);
  pin Actions by commit.
- Air-gapped install path with no outbound dependencies.
- Run CI against Postgres and OPA for real, and add fault-injection tests
  for each fail-closed claim.

### 5.9 Assurance package

Buyers in these sectors need documents as much as features:

- Control mapping from product features to SOC 2, ISO 27001, ISO 42001,
  NIST AI RMF, DORA and EU AI Act articles, with the evidence each produces.
- Shared-responsibility matrix (what the product enforces versus what the
  deployer must configure).
- Independent penetration test and, for a hosted offering, SOC 2 Type II and
  ISO 27001; ISO 42001 is becoming a differentiator for AI vendors.
- Validation kit for life sciences (requirements traceability, IQ/OQ
  scripts), and a DORA-oriented pack (dependency register, exit plan,
  incident export).
- Vulnerability disclosure with a real contact address and SLAs, and a
  signed release process.

## 6. Sequenced plan

**Phase A: make the claims true (two to four weeks).**
Fix configuration naming and the image build (D1-D3). Put a permission check
on every route and take role, tenant and principal from per-principal
credentials rather than headers (C1-C3, C7). Make the approver the
authenticated caller and block self-approval (C4). Move the delegation secret
into settings and refuse to start with defaults in a production profile (C5).
Add the ledger chain-head check, database-level append-only enforcement and
per-tenant append locking (A1, A2, A6). Correct `SECURITY.md` so it describes
only what exists. Run CI against Postgres and make `pip-audit` blocking.

**Phase B: enterprise baseline (one to two quarters).**
OIDC/SAML/SCIM and service identities; RLS; KMS-backed signing with external
checkpoints and an offline verifier; encrypted payload store; OPA mandatory
with signed bundles and real version recording; Vault broker; schema
validation; real migrations; worker-based execution; Helm chart with HA and
backup; supply-chain controls; SIEM export. This is the point at which a
regulated design partner can run a non-production pilot and their security
team can review it honestly.

**Phase C: regulated-grade (following two quarters).**
N-of-M approvals with binding and re-authentication; model and agent
inventory with gated promotion; retention, legal hold and erasure; BYOK and
residency; multi-level kill switches; policy shadow mode and baseline packs;
FIPS build; air-gapped packaging; evidence packs per regime.

**Phase D: independent assurance (parallel with C).**
Penetration test, SOC 2 Type II and ISO 27001 for any hosted offering,
ISO 42001, and published control mappings.

Relative to the current `ROADMAP.md`: identity and audit hardening sit in
Phase 4 behind multi-agent orchestration and the knowledge layer (Phase 3).
For the stated financial-services wedge that order should be reversed. A
bank cannot pilot multi-agent handoffs on a system with a shared API key, but
it can pilot single-agent governed tool calls on one with real identity and a
defensible ledger.

## 7. What is already strong

Worth keeping and saying clearly to buyers:

- A single choke point for tool calls with deny-by-default evaluation.
- Fail-closed behaviour when the policy engine is unreachable, when an
  approval times out, and when a budget is exhausted, with tests for each.
- A risk engine where model-based scoring can only raise risk, never lower it.
- Per-tenant hash chains with signatures; the structure is sound and needs
  anchoring, not redesign.
- Interfaces (policy engine, secret broker, event bus, workflow backend)
  that let the production implementations be swapped in without touching the
  orchestration code.
- A threat model that already tracks the agent-specific risks the OWASP and
  NIST work has since formalised.

## 8. Sources and caveats

Regulatory status was checked by web search on 2026-12-03. The results were
mostly secondary commentary, and two of the items below were described
inconsistently across sources. Verify against the primary text before quoting
dates to a customer.

- EU AI Act Digital Omnibus (reported as Regulation (EU) 2026/1744; Annex III
  high-risk obligations moved to 2 December 2027, Annex I to 2 August 2028):
  <https://www.regulation-ai.eu/en/omnibus/>,
  <https://www.euaiact.com/digital-omnibus-ai>,
  <https://obligara.com/news/2026-11-13-eu-ai-act-digital-omnibus-delay>
- US model risk guidance (reported as SR 26-2 / OCC Bulletin 2026-13 /
  FDIC FIL-15-2026 of 17 April 2026, superseding SR 11-7, with generative and
  agentic AI out of scope; one source contradicts this):
  <https://commacompliance.com/regulations/model-risk-management-2026>,
  <https://www.thedataexperts.us/writing/ai-model-risk-management-sr-11-7.html>
- NIST AI Agent Standards Initiative and NCCoE agent identity work (concept
  paper February 2026; ten design tenets October 2026; nothing final yet):
  <https://www.nist.gov/caisi/ai-agent-standards-initiative>,
  <https://www.nccoe.nist.gov/news-insights/new-concept-paper-identity-and-authority-software-agents>,
  <https://www.biometricupdate.com/202611/nist-sets-10-principles-for-ai-agent-identity-and-authorization>
- OWASP Top 10 for Agentic Applications (December 2025):
  <https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/>
- FINRA 2026 Regulatory Oversight Report and observations on AI agents:
  <https://www.finra.org/media-center/newsreleases/2025/finra-publishes-2026-regulatory-oversight-report-empower-member-firm>,
  <https://www.finra.org/media-center/blog/observations-on-ai-agents>
- MAS Guidelines on AI Risk Management (reported final in October 2026):
  <https://www.mas.gov.sg/news/media-releases/2026/mas-sets-out-supervisory-expectations-on-responsible-ai-adoption-by-financial-institutions>
- FCA approach to agentic AI:
  <https://www.fca.org.uk/firms/innovation/ai-approach/agentic-ai>

Other regimes in section 4 (DORA, SEC 17a-4, HIPAA, 21 CFR Part 11, GDPR,
SOC 2, ISO 27001/42001, PCI DSS, FedRAMP) are cited from general knowledge
and were not re-checked for recent amendments. This document is an
engineering assessment, not legal advice; the control mapping should be
reviewed by counsel for each target jurisdiction.

Not covered: performance and load behaviour, a line-by-line review of
`orchestrator/service.py` beyond the authorization path, and the dashboard's
front-end security.

## 9. Implementation status (v0.2.0)

Sections 1-8 describe the code as audited (v0.1). This section records what
was changed afterwards. "Done" means implemented and covered by a test that
runs in this repository; anything weaker is stated.

### 9.1 Findings

| # | Status | How |
|---|---|---|
| C1 | Done | Role comes from the API key record or OIDC token; `X-Role` ignored. |
| C2 | Done | Tenant comes from the credential; Postgres RLS shipped as a migration and tested under a non-owner role. |
| C3 | Done | `require(permission)` on every route; a test fails if a route lacks it. |
| C4 | Done | Approver is the caller; no self-approval; N-of-M; approval bound to an action hash. |
| C5 | Done | EdDSA delegation tokens from a configured key; JWKS published. |
| C6 | Done | Subject is the authenticated caller, actor is the agent; issuance and revocation are in the database; unknown tokens are denied. |
| C7 | Done, with a limit | Constant-time comparison; production refuses the default key; failed-auth throttle is per process, not shared across replicas. |
| A1 | Done | Gapless sequence, signed chain head, external signed checkpoints. |
| A2 | Done | Append-only triggers (also bind the table owner) and revoked grants for the application role. |
| A3 | Partly | Key ID per entry, key ring and rotation; production requires a configured key. The service still holds the key: no KMS/HSM adapter. External checkpoints are what limit a re-signing attack. |
| A4 | Done | Encrypted per-tenant evidence store; redacted copy and digest in the chain. |
| A5 | Done for the built-in engine; OPA path untested here | Digest of loaded Rego modules / of the evaluator source. See 9.3. |
| A6 | Done | Chain head row locked on append; 160 concurrent appends tested on Postgres. |
| A7 | Partly | Authorization is recorded and committed before a tool's side effect. On the security-violation path a failed audit write is still only logged (at error level); the request is denied either way. |
| A8 | Partly | More patterns (JWT, cloud keys, PEM, SSN, Luhn-checked PAN, IBAN), `x-sensitive` schema annotation, event payloads redacted. Pattern redaction remains best effort for free-text PII. |
| A9 | Not done | No RFC 3161 time-stamping. |
| D1 | Done | Both prefixed and conventional names are read. |
| D2 | Done | Manifests configure Postgres; CI runs a Postgres job. |
| D3 | Done, image build unverified here | Paths corrected; no container runtime was available to build the image in the authoring environment. CI builds it. |
| D4 | Done | Explicit Alembic migrations, tested up/down/up; no `create_all` in production. |
| D5 | Done | Worker runs queued tasks and reclaims stale ones by lease. Inline execution remains the default API mode. |
| D6 | Mostly | OPA bearer token support, OPA as a localhost sidecar, NetworkPolicies, pinned image tag, PDB, backup CronJob. No mTLS between components; bundled Postgres is still single-replica (use a managed one). |

### 9.2 Documented-but-absent controls (3.4) and medium gaps (3.5)

| Item | Status |
|---|---|
| Signature-verified agent and tool definitions | Done (registry seals verified before each invocation). Policy bundles are digest-pinned, not signed. |
| Pinned dependencies | Done (`requirements.lock` with hashes). |
| Blocking dependency audit | Done. |
| RLS | Done. |
| Credential brokering | Done for Vault KV v2 static secrets (tested against a fake Vault HTTP API, not a real server). No dynamic secrets. |
| Tool argument schema validation | Done. |
| Atomic budget enforcement | Done (row locks; tested under concurrency on Postgres). |
| Model governance | Partly: each model call is audited with provider and model; agents carry governance metadata and need second-person validation. No model inventory, evaluation gates or drift monitoring. |
| Data governance | Partly: encrypted evidence, erasure, retention job, legal hold. No field classification or residency controls. |
| Operational resilience | Partly: backup CronJob, PDB, restore-then-verify procedure. No load, chaos or restore tests. |
| Kill switches | Done (agent, tenant, global; database-backed). |
| Supply chain | Mostly: SBOM, SAST, image scan, signed images with provenance. Actions are still pinned by tag, and the release workflow has never run. |
| Dashboard | Unchanged apart from using a per-principal key; no user login. |
| Admin actions audited | Done. |

### 9.3 Verification limits

- OPA: the adapter fix, the Rego unit tests and the OPA integration test were
  written but **not executed** in the authoring environment (no OPA binary
  could be run there). CI installs OPA and runs them; treat the OPA path as
  unverified until that job is green.
- The container image, the Kubernetes manifests (YAML-parsed only) and both
  GitHub workflows have not been run.
- Everything else listed as done is covered by the SQLite suite and, where it
  depends on Postgres, by `tests/integration/test_postgres.py` run against
  PostgreSQL 16.

### 9.4 Recommendations from section 5 not implemented

KMS/HSM signing; trusted time; signed policy bundles, shadow evaluation and
regime policy packs; approval delegation, escalation and metrics; dynamic
secrets; per-tool egress allowlists and output inspection; MCP integration;
model inventory, evaluation gates and drift monitoring; field classification,
mTLS, FIPS build and region pinning; SAML and SCIM; Helm chart and air-gapped
install; fault-injection tests; and everything in 5.9 that requires a third
party (penetration test, SOC 2, ISO, validation kit). A control mapping and
shared-responsibility matrix were written
(`docs/compliance/control-mapping.md`); they are unaudited.

## 10. Implementation status (v0.3.0)

Section 9 is kept as written for v0.2.0. This section supersedes 9.3 and 9.4.

### 10.1 Items open after v0.2.0

| Item | Status |
|---|---|
| OPA path unverified | Verified. CI runs `opa test` (7/7) and the integration test against a real OPA; the cluster install takes its decisions from the OPA sidecar. |
| Image, manifests, workflows not run | The `ci` workflow runs on every push: image build and vulnerability scan, Helm lint, schema validation of the rendered chart, install into a kind cluster, smoke test. The `release` workflow has still never run (it needs a version tag). |
| Vault broker tested against a fake | Tested in CI against a real Vault: Transit signing (Ed25519 and P-256), data-key wrapping, KV, dynamic database credentials with revocation. |
| No KMS/HSM adapter | Vault Transit signer and key wrapping. Other KMS products are reached through Vault or by implementing the `Signer` interface; no cloud-KMS adapter ships. |
| Redaction best effort | Strict (allow-list) mode, `x-sensitive` schema fields and a pluggable detector were added. Free-text detection remains pattern-based. |
| Login throttle per process | Shared counter in the database. |
| Step approvals not bound to arguments | Bound to the argument hash; a changed call needs a new approval. |
| Audit write failure only logged | The record is spooled to disk and replayed into the ledger by the worker. The denial stands either way. |
| 0.1 data must be recreated | `acp-admin upgrade-from-0.1` migrates a 0.1 database in place and archives the old ledger for `verify-legacy-archive`; tested against a database produced by the 0.1 code. |
| `ACP_JWT_SECRET`, `decided_by` | The behaviour is intentional: a shared symmetric secret and a caller-named approver were the defects. For compatibility the API accepts a `decided_by` field from 0.1 clients and ignores it (the decision is attributed to the caller), and the posture report warns when `ACP_JWT_SECRET` is still set. |
| RFC 3161 timestamps | Done, with a pinned authority certificate and revocation checking against operator-supplied CRLs or an OCSP response fetched and stored with each token. |
| Signed policy bundles, shadow evaluation | Done. |
| Approval escalation and delegation | Done. |
| Dynamic Vault secrets | Done, restricted to configured path prefixes. |
| Per-tool egress allowlists, sandbox | Done. The sandbox is process-level, not a microVM. |
| Model inventory, drift monitoring | Done. Drift covers behaviour (tool use, denial and failure rates) and quality scores supplied by the operator's reviewers or evaluators; the control plane does not judge output itself. |
| mTLS | Done on the API listener and towards OPA and Vault. |
| Workload identity | SPIFFE X.509-SVIDs on the mTLS listener map to a tenant and role. No Workload API client and no federation. |
| Cloud KMS | AWS KMS signer and key wrapper. Tested against an emulation, not AWS. Other clouds go through Vault. |
| SAML and SCIM | Done: IdP- and SP-initiated SAML with signed (optionally encrypted) assertions and single logout; SCIM Users and Groups with RFC 7644 filters and Bulk. Tested against this repository's own test IdP only. |
| FIPS build | A UBI-based image and a P-256 path; CI builds it and the self-check passes with the OpenSSL FIPS provider forced on. Not run on a FIPS-mode host; not assessed. |
| Data residency | Done at the control plane. Physical location of data is the operator's infrastructure. |
| Helm chart, air-gapped install | Chart installed in CI; bundle built, checksum-verified, loaded and tamper-tested in CI. No real disconnected install has been performed. |

### 10.2 Not done, and why

- Penetration test, SOC 2, ISO 27001 and an auditor's review of the control
  mapping need an independent third party. `docs/security/assessment-readiness.md`
  prepares for them; it does not replace them.
- From section 5, done after the first 0.3 pass: regime policy packs (PCI
  DSS, HIPAA, SOX, EU AI Act), MCP tools, evaluation gates on model approval,
  fault-injection tests, and an IQ/OQ kit with a PQ template.
- Done in a later pass: SPIFFE workload identity, an AWS KMS adapter, SAML
  single logout and encrypted assertions, SCIM filters and Bulk, OCSP for the
  timestamp authority's certificate, and monitoring of output quality from
  supplied scores.
- Still not implemented: KMS adapters for other clouds (use Vault), a SPIFFE
  Workload API client and trust-domain federation, signed AuthnRequests, the
  SAML SOAP logout binding, and any judgement of output quality by the control
  plane itself.

### 10.3 Verification limits

- The SAML code and the DER/XML handling behind it and behind RFC 3161 were
  written for this project and tested against hostile inputs produced here.
  They have not had independent review or been run against a commercial IdP
  or a public timestamp authority.
- The chart's network policies are observed in the CI cluster (the API is
  unreachable from outside the ingress namespace; an API pod cannot open a
  port the chart does not list). Other network plugins were not tried.
- The MCP client was tested against a fake server written here, and the
  policy packs against inputs written here; neither has met a third-party
  system or a compliance reviewer.
- The AWS KMS adapter was tested against the published SigV4 vector and a KMS
  emulation written here; the SPIFFE path with certificates made in the tests,
  not SPIRE; OCSP against a responder built in the tests. None has met the
  real service.
- The release workflow is unexercised: it runs only on a version tag. CI
  rehearses its build, attestations and signing against a registry inside the
  job with a throwaway key, which leaves keyless signing and the GitHub
  attestation untested.

