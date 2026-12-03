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

## Operator responsibilities

| Area | You must provide |
|---|---|
| Independent assurance | Penetration test; SOC 2 / ISO 27001 / sector audits of your deployment |
| Key custody | KMS/HSM storage, rotation schedule and backup for the three keys; dual control over them |
| Checkpoint sink | Storage that database and platform administrators cannot rewrite; trusted time if your regime needs it |
| Identity lifecycle | Joiner/mover/leaver in your IdP; periodic access reviews; MFA at the IdP |
| Network | TLS termination, WAF/rate limiting, egress restriction, private database connectivity |
| Database | Managed, replicated, encrypted at rest, PITR, restore tests followed by ledger verification |
| Availability | Capacity, multi-zone deployment, RTO/RPO targets, incident response |
| Data governance | Classification of what agents may process, DPIAs, residency, processor agreements with model providers |
| Model risk | Model inventory, validation and monitoring of the models the agents call |
| Tool isolation | Sandbox for untrusted tool code |
| Policy content | The Rego you load is yours to review, test and sign off |

## Not available

Listed in `SECURITY.md` under "What is NOT provided". If a control you need
depends on one of those, treat it as a gap.
