# Control mapping and shared responsibility

This maps what the software enforces to common control families, and states
what remains the operator's job. It is an aid for a control owner's own
assessment, **not** a certification or an attestation: no auditor has reviewed
this project. Framework references are indicative.

## Enforced by the software

| Control objective | Indicative references | What the software does | Evidence |
|---|---|---|---|
| Unique identification and authentication | SOC 2 CC6.1; ISO 27001 A.5.16, A.8.5; HIPAA §164.312(d); 21 CFR 11.10(d) | Per-principal API keys (hashed, expiring, revocable) and OIDC; no shared day-to-day credential | `ApiKeyCreated/Revoked` audit events; `GET /api-keys` |
| Role-based access, least privilege | SOC 2 CC6.2–6.3; ISO A.5.15, A.8.2 | Six roles, permission check on every route, per-agent tool grants, ABAC on risk level | `PermissionDenied` events |
| Segregation of duties | SOC 2 CC5.1; ISO A.5.3; SOX ITGC; SR 11-7 (independent validation) | No self-approval; N-of-M approvers; creator cannot validate own agent | `ApprovalGranted` entries name each approver |
| Logical tenant separation | SOC 2 CC6.1; ISO A.8.3 | Tenant from credential; Postgres row-level security under a non-owner role | `tests/integration/test_postgres.py`; `/admin/posture` |
| Audit trail integrity | SOC 2 CC7.2; ISO A.8.15; 21 CFR 11.10(e); SEC 17a-4(f) (audit-trail alternative); PCI DSS 10.3 | Hash chain, signatures, gapless sequence, append-only triggers, external signed checkpoints, offline verifier | `acp-audit-verify` output |
| Human oversight of high-risk actions | EU AI Act Art. 14; NIST AI RMF MANAGE | Policy-required approval bound to the exact action; kill switches | `ApprovalRequested/Granted/Rejected`, `KillSwitchChanged` |
| Record-keeping for AI system operation | EU AI Act Art. 12; ISO/IEC 42001 A.6.2.8 | Every policy decision, model call and tool call recorded with the policy version that decided | Audit export |
| Change control of agent and policy definitions | SOC 2 CC8.1; ISO A.8.32 | Versioned agents; signed seals; policy digest pinned per decision; changes audited with actor | `AgentUpdated`, `PolicyChanged` |
| Confidentiality of logged data | GDPR Art. 32; HIPAA §164.312(a)(2)(iv); PCI DSS 3.4 | Redaction of secrets/PAN/SSN/IBAN in the chain; encrypted payload store with per-tenant keys | `tests/unit/test_audit.py` |
| Erasure and retention | GDPR Art. 17, 5(1)(e) | Per-entry payload erasure and tenant key destruction without breaking the chain; retention job; legal hold | `AuditEvidenceErased`, `LegalHoldChanged` |
| Secret handling | SOC 2 CC6.1; ISO A.8.24 | Secrets brokered from Vault per call, never returned to agents | `tests/unit/test_services.py` |
| Secure configuration | CIS; ISO A.8.9 | Production profile refuses insecure settings | `/admin/posture` |
| Supply chain integrity | SLSA; SSDF PW.4; EO 14028 | Hash-pinned dependencies, SBOM, vulnerability and image scans, signed images with provenance | CI artifacts, cosign verification |
| Provisioning and deprovisioning | SOC 2 CC6.2; ISO A.5.16, A.5.18 | SAML sign-on against pinned certificates with single logout; SCIM users and groups; SPIFFE identities for workloads; deactivation revokes sessions at once; optional refusal of unprovisioned users | `Scim*`, `SsoLogin` events; `tests/security/test_sso_scim.py` |
| Cryptographic key custody | ISO A.8.24; PCI DSS 3.6; FIPS 140-3 (module boundary is Vault/HSM) | Signing and data-key wrapping can stay in Vault Transit; P-256 option for approved-algorithm deployments | `tests/integration/test_vault_real.py`; `acp-admin fips-check` |
| Trusted time on records | SEC 17a-4(f); eIDAS (timestamp evidence); 21 CFR 11.10(e) | RFC 3161 token on each checkpoint from a pinned authority, checked offline | `acp-audit-verify`; `tests/unit/test_timestamp.py` |
| Policy change control | SOC 2 CC8.1; ISO A.8.32 | Tenant policy bundles are signed; a bundle can run in shadow and its decisions are compared before it enforces | `PolicyChanged`, `PolicyShadowDivergence` |
| Timely human decision | EU AI Act Art. 14 | Approval delegation with an audit trail; escalation of undecided approvals; step approvals bound to the exact arguments | `ApprovalEscalated`, `ApprovalAuthorityDelegated` |
| Model inventory and independent validation | SR 11-7; ISO/IEC 42001 A.6; NIST AI RMF GOVERN/MAP | Models are registered, approved by someone other than the registrant, checked at agent activation and task admission; retirement blocks use | `Model*` events; `tests/security/test_models_residency.py` |
| Ongoing monitoring | SR 11-7; EU AI Act Art. 72; NIST AI RMF MEASURE | Behavioural drift (tool use, denial and failure rates) against a baseline, recorded on the ledger | `DriftDetected`; `GET /agents/{id}/drift` |
| Data residency | GDPR Ch. V; sector localisation rules | A tenant pinned to a region is refused by deployments in another; models and HTTP tools carry regions | `tests/security/test_models_residency.py` |
| Transmission security | SOC 2 CC6.7; ISO A.8.20; HIPAA §164.312(e); PCI DSS 4.2 | TLS and optional client-certificate verification on the listener; TLS/mTLS to OPA and Vault; production refuses to start without TLS or a declared terminator | `tests/security/test_mtls.py`; `/admin/posture` |
| Regulation-specific rules | PCI DSS 3.4, 7.2; 45 CFR 164.308(b), 164.502; SOX 404; EU AI Act Art. 5, 14 | Rego packs enabled per tenant; an enabled pack that is missing denies | `opa test integrations/opa/policies`; `PolicyEvaluated` entries with `pack.*` refs |
| Model validation evidence | SR 11-7; ISO/IEC 42001 A.6.2.4 | Approval refused until recorded evaluation results meet the thresholds for the risk tier | `ModelEvaluationRecorded`; `GET /models/{id}/gates` |
| Third-party tool integrity | OWASP LLM03, LLM06; ISO A.5.19 | Remote MCP tools pinned to the reviewed definition; changed tools refused | `tests/security/test_tool_runtime.py` |
| Resilience of controls | SOC 2 CC7.5, A1.2; DORA Art. 11 | Each dependency failing mid-request leads to denial, not an unrecorded action | `tests/security/test_fault_injection.py` |
| Computerised system validation | 21 CFR 11.10(a); EU GMP Annex 11; GAMP 5 | Scripted IQ/OQ protocol with a signable record; PQ template | `scripts/validation_kit.py`; `docs/compliance/validation.md` |
| Tool containment | ISO A.8.22, A.8.23; OWASP LLM06 | Deny-by-default egress per tool and per deployment, private-address refusal, no redirects; process sandbox with resource limits and no network | `tests/security/test_tool_runtime.py` |

## Operator responsibilities

| Area | You must provide |
|---|---|
| Independent assurance | Penetration test; SOC 2 / ISO 27001 / sector audits of your deployment |
| Key custody | The Vault (or HSM behind it) that holds the keys, its unseal/backup procedure, rotation schedule and dual control. The software uses Transit; it does not operate Vault |
| Checkpoint sink | Storage that database and platform administrators cannot rewrite; trusted time if your regime needs it |
| Identity lifecycle | Joiner/mover/leaver in your IdP (pushed through SCIM or enforced at OIDC); periodic access reviews; MFA at the IdP |
| Network | TLS termination, WAF/rate limiting, egress restriction, private database connectivity |
| Database | Managed, replicated, encrypted at rest, PITR, restore tests followed by ledger verification |
| Availability | Capacity, multi-zone deployment, RTO/RPO targets, incident response |
| Data governance | Classification of what agents may process, DPIAs, processor agreements with model providers; where the database and its backups physically reside |
| Model risk | The validation work itself (the software records who approved a model, not whether the validation was sound); output-quality monitoring |
| Tool isolation | A sandboxed container runtime (gVisor, Kata) for hostile tool code; a CNI that enforces the network policies |
| Policy content | The Rego you load is yours to review, test and sign off |

## Not available

Listed in `SECURITY.md` under "Limits you should know about". If a control you
need depends on one of those, treat it as a gap.

## Status of this mapping

This mapping was written by the authors of the software. No auditor has
reviewed it, the references are indicative, and it is not a statement of
compliance with any of the frameworks named. Use it as a starting point for
your own control owner and assessor; `docs/security/assessment-readiness.md`
lists the evidence they will ask for.
