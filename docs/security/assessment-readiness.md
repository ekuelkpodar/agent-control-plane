# Preparing for an independent assessment

No penetration test, SOC 2 or ISO 27001 audit of this software or of any
deployment of it has been performed. Those are done by independent parties
against a running deployment and its operating organisation, so they cannot be
supplied by the repository. This page is what to hand an assessor so their time
goes into testing.

## Scope to give a penetration tester

| Surface | Where | Worth their attention |
| --- | --- | --- |
| REST API | `/api/v1/*` | Authorisation on every route (`require(...)`), tenant isolation, approval binding, kill switches |
| SSO | `/sso/saml/acs` | XML signature verification (`src/acp/identity/saml.py`): wrapping, canonicalisation, replay, algorithm confusion. Written in-house; highest priority for review |
| Provisioning | `/scim/v2/*` | Role escalation through group membership, cross-tenant access |
| Delegation tokens | `/.well-known/jwks.json` | Token forgery, audience and tenant confusion |
| Tool runtimes | `src/acp/tools/runtime.py` | SSRF and DNS rebinding in HTTP tools; sandbox escape and resource exhaustion in code tools |
| Audit ledger | database, checkpoint sink | Rewriting or truncating history as a database administrator; RFC 3161 verification (`src/acp/governance/timestamp.py`, also in-house DER parsing) |
| Database | PostgreSQL roles | Row-level security bypass as the `acp_app` role |
| Policy | OPA sidecar, tenant bundles | Bypassing the decision point; unsealed or shadow bundles being enforced |
| Supply chain | image, chart, lock file | Signature and provenance verification, dependency confusion |

Useful starting material: `SECURITY.md` (claims and the tests behind each),
`tests/security/` (what is already covered), `docs/research/
regulated-enterprise-readiness.md` (the original findings and their status).

## Evidence the software can produce for an audit

| Evidence | How |
| --- | --- |
| Who did what, with which approval | `GET /api/v1/audit/export`, verified offline with `acp-audit-verify` |
| That the log is complete and untampered | chain verification against external checkpoints (and timestamps) |
| Access list and its changes | `GET /api/v1/api-keys`; `ApiKeyCreated/Revoked`, `Scim*`, `SsoLogin` events |
| Segregation of duties | approval entries naming distinct approvers; `ModelApproved`, agent validation events |
| Change control | `AgentUpdated`, `PolicyChanged`, policy digests on every decision |
| Configuration baseline | `GET /api/v1/admin/posture` |
| Installation verification | `scripts/smoke_test.py <url> <key>`; qualification record from `scripts/validation_kit.py` (`docs/compliance/validation.md`) |
| Software bill of materials and scan results | CI artifacts; image signature and provenance from the release workflow |

## What the control mapping is

`docs/compliance/control-mapping.md` maps features to control objectives. It
was written by the authors of the software and has not been reviewed by an
auditor or lawyer. Use it as a starting index, not as an attestation.
