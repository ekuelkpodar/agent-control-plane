# Production deployment

The service refuses to start with `ACP_ENVIRONMENT=production` unless every
item below is in place. `GET /api/v1/admin/posture` (platform_admin) lists what
is still missing.

## 1. Keys

Generate three independent 32-byte keys and store them in your secret manager:

```bash
python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"
```

| Variable | Purpose | If lost |
|---|---|---|
| `ACP_LEDGER_SIGNING_KEY_B64` | Signs audit entries, chain heads, checkpoints, registry seals | Old entries still verify with the public key; new key needed |
| `ACP_DELEGATION_SIGNING_KEY_B64` | Signs short-lived delegation tokens | Outstanding tokens become invalid (15 min TTL) |
| `ACP_DATA_ENCRYPTION_KEY_B64` | Wraps the per-tenant keys of the encrypted audit payload store | **Stored payloads are unrecoverable** — back it up |

Rotating the ledger key: record the current public key
(`GET /api/v1/audit/keys`), deploy the new seed, and append the old public key
to `ACP_LEDGER_VERIFY_KEYS_B64`. Entries name the key that signed them.
After a rotation, re-save agents and tools (or accept that their integrity
seals are verified against the retired key in the key ring).

## 2. Database

1. Create the database with an owner role (used by migrations and the worker).
2. `alembic upgrade head` — creates the schema, the append-only triggers on the
   ledger, and row-level security policies.
3. As that owner, run `infrastructure/postgres/roles.sql`, then set passwords:
   `ALTER ROLE acp_app PASSWORD '...'`.
4. Point the **API** at `acp_app`. RLS binds it to the authenticated tenant and
   it has no UPDATE/DELETE on the ledger. The posture check refuses a
   production API whose role is a superuser, has BYPASSRLS, or owns the tables.
5. Point the **worker** at the owner role: it works across tenants (outbox,
   checkpoints, retention) and has no inbound network surface.

Use TLS to the database (`?sslmode=verify-full`) and encryption at rest from
your provider.

## 3. Identity

- **Humans**: set `ACP_OIDC_ISSUER`, `ACP_OIDC_AUDIENCE`, `ACP_OIDC_JWKS_URL`.
  The token must carry the tenant (`ACP_OIDC_TENANT_CLAIM`) and roles
  (`ACP_OIDC_ROLES_CLAIM`); map IdP groups with
  `ACP_OIDC_ROLE_MAP=grc-approvers=approver,platform-eng=agent_operator`.
- **Services**: mint a key per service with `POST /api/v1/api-keys`
  (`{principal, role, ttl_days}`). The secret is shown once; only a hash is stored.
- **Bootstrap key**: start once with `ACP_BOOTSTRAP_KEY_ENABLED=true` and a
  strong `ACP_API_KEY`, mint the first tenant_admin keys, then set it to
  `false` and redeploy.

## 4. Policy

Run OPA next to the API (sidecar in the manifests) loaded with
`integrations/opa/policies/`. Set `OPA_URL`. Every decision records a digest of
the loaded Rego, so an audit entry identifies the policy that decided. OPA
unreachable means deny.

Regulatory packs ship in `integrations/opa/policies/packs/`: `pci`, `hipaa`,
`sox` and `eu_ai_act`. A tenant switches them on in its policy
(`PUT /api/v1/policies {"content": {"packs": ["pci", "hipaa"]}}`). Each pack's
header lists the tool metadata it reads (for example `data_classes`,
`pci_scope`, `baa`, `financial_reporting`); label your tools accordingly.
Enabling a pack that OPA has not loaded, or enabling any pack without OPA,
denies every action for that tenant rather than skipping the control. Read a
pack before you rely on it and adapt it with your compliance owner.

## 5. Audit checkpoints

Set `ACP_AUDIT_CHECKPOINT_DIR` to a mount of non-rewritable storage (object
lock, WORM) and/or `ACP_AUDIT_CHECKPOINT_WEBHOOK_URL` to your SIEM collector.
The worker appends a signed checkpoint per tenant (one `.jsonl` file per
tenant, named by a hash of the tenant ID) every
`ACP_AUDIT_CHECKPOINT_INTERVAL_SECONDS`. Without an external checkpoint, a
database administrator could truncate the ledger tail undetected.

### Verifying independently of the service

```bash
curl -H "Authorization: Bearer $AUDITOR_KEY" $ACP/api/v1/audit/export > ledger.ndjson
curl -H "Authorization: Bearer $AUDITOR_KEY" $ACP/api/v1/audit/keys   > keys.json
acp-audit-verify ledger.ndjson --keys keys.json --checkpoints /mnt/worm/acp/*.jsonl
```

Keep `keys.json` from a trusted moment (or obtain the public key out of band):
a verifier that fetches keys from the system under audit proves little. Run
this after every database restore; a restore that rolls the ledger back fails
against the checkpoints.

## 6. Secrets for tools

`ACP_SECRET_BROKER=vault`, `VAULT_ADDR`, and a token delivered as a file
(`ACP_VAULT_TOKEN_FILE`, e.g. from the Vault agent). Tool credentials live at
`<mount>/<prefix>/<tenant>/<tool>` (KV v2). Use `none` if no tool needs
credentials. `env` is refused in production.

## 7. Governance settings

- `ACP_APPROVALS_REQUIRED_BY_RISK=critical:2` — distinct approvers per risk level.
- `ACP_REQUIRE_AGENT_VALIDATION=true` (always on in production): an agent must
  be validated by someone other than its creator before activation.
- Retention: `ACP_AUDIT_PAYLOAD_RETENTION_DAYS`, `ACP_EVENT_RETENTION_DAYS`.
  Legal hold (`PUT /api/v1/audit/legal-hold?engaged=true&reason=...`) suspends
  payload erasure and retention for the tenant.

## 8. Kubernetes

```bash
kubectl kustomize --load-restrictor=LoadRestrictionsNone infrastructure/kubernetes | kubectl apply -f -
kubectl -n agent-control-plane wait --for=condition=complete job/acp-migrate
```

Create the `acp-secrets` Secret first (keys listed in `kustomization.yaml`).
Replace the image reference with the digest of a release you verified:

```bash
cosign verify ghcr.io/<owner>/agent-control-plane@<digest> \
  --certificate-identity-regexp 'https://github.com/<owner>/agent-control-plane/.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Terminate TLS at the ingress (or mesh), restrict the egress rule in
`network-policy.yaml` to your gateway, and replace the bundled Postgres with a
managed, replicated instance with point-in-time recovery.

### Helm

```bash
helm install acp infrastructure/helm/agent-control-plane -n acp --create-namespace -f values.yaml
```

The chart runs the migration as a pre-install/pre-upgrade hook, loads the OPA
sidecar with the policies shipped in the image, and exposes TLS and mutual TLS
on the listener (`tls.*`), Vault Transit key custody (`signer.*`), a sandboxed
`runtimeClassName`, the FIPS image (`fips`), the deployment region (`region`)
and a mirrored registry (`global.imageRegistry`). After the first install apply
`infrastructure/postgres/roles.sql` and restart the deployments; then run
`scripts/smoke_test.py <url> <platform-admin key>`.

For networks without internet access see [air-gapped.md](air-gapped.md); for
FIPS see [fips.md](fips.md).

## 9. Key custody in Vault

With `ACP_SIGNER_BACKEND=vault-transit` the service holds no private signing
key. Create the keys once (`ed25519` or `ecdsa-p256`):

```bash
vault write transit/keys/acp-ledger type=ed25519
vault write transit/keys/acp-delegation type=ed25519
vault write transit/keys/acp-data type=aes256-gcm96
```

and set `ACP_LEDGER_TRANSIT_KEY`, `ACP_DELEGATION_TRANSIT_KEY` and
`ACP_DATA_ENCRYPTION_TRANSIT_KEY`. The service's Vault policy needs `read` on
`transit/keys/<name>` and `update` on `transit/sign/<name>`,
`transit/encrypt/acp-data` and `transit/decrypt/acp-data`; nothing else.
Rotate with `vault write -f transit/keys/<name>/rotate` and restart: new
signatures name the new key version, older versions keep verifying.
Each signature is a call to Vault, so ledger throughput follows Vault's.

### AWS KMS instead of Vault

With `ACP_SIGNER_BACKEND=aws-kms` the keys live in KMS. Create two asymmetric
keys (`ECC_NIST_P256`, usage `SIGN_VERIFY`) and one symmetric key, then set
`ACP_AWS_KMS_REGION`, `ACP_LEDGER_KMS_KEY_ID`, `ACP_DELEGATION_KMS_KEY_ID` and
`ACP_DATA_ENCRYPTION_KMS_KEY_ID` (key id, ARN or `alias/...`).
`ACP_AWS_KMS_ENDPOINT` selects a VPC or FIPS endpoint. Credentials come from
the pod's IAM role (IRSA: `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE`) or
from `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`. The role needs
`kms:GetPublicKey` and `kms:Sign` on the signing keys and `kms:Encrypt` and
`kms:Decrypt` on the data key; nothing else. To rotate a signing key, create a
new KMS key, point the setting at it and add the old public key to
`ACP_LEDGER_VERIFY_KEYS_B64`. Allow the KMS (and STS) hosts in the network
policy. This adapter has not been run against AWS; see `SECURITY.md`.

## 10. Transport security

| Hop | Setting |
|---|---|
| Clients to API | `ACP_TLS_CERT_FILE`, `ACP_TLS_KEY_FILE`; add `ACP_TLS_CLIENT_CA_FILE` and `ACP_TLS_REQUIRE_CLIENT_CERT=true` for mutual TLS. Or `ACP_TLS_TERMINATED_UPSTREAM=true` behind a mesh. Production requires one of the two. |
| API to OPA | `ACP_OPA_CA_FILE`, `ACP_OPA_CLIENT_CERT_FILE`, `ACP_OPA_CLIENT_KEY_FILE` (the default sidecar listens on loopback inside the pod) |
| API and worker to Vault | `ACP_VAULT_CA_FILE`, `ACP_VAULT_CLIENT_CERT_FILE`, `ACP_VAULT_CLIENT_KEY_FILE` |
| API and worker to PostgreSQL | in the URL: `?sslmode=verify-full&sslrootcert=...&sslcert=...&sslkey=...` |

### Workload identity (SPIFFE)

With mutual TLS on the listener, a workload can authenticate with its
X.509-SVID instead of an API key. Set `ACP_TLS_CLIENT_CA_FILE` to the trust
domain's bundle, `ACP_SPIFFE_TRUST_DOMAIN` to its name, and map identities:

```
ACP_SPIFFE_ID_MAP={"spiffe://corp.example/ns/agents/sa/planner": {"tenant": "t1", "role": "agent_operator"},
                   "spiffe://corp.example/ns/audit/*": {"tenant": "t1", "role": "auditor"}}
```

An exact ID wins over a `/*` prefix; the longest prefix wins among prefixes. A
certificate from another trust domain, with no SPIFFE ID or with more than one
is refused. `platform_admin` cannot be granted this way. A request that
carries an `Authorization` header is authenticated by that header instead.

## 11. Single sign-on and provisioning

OIDC is configured in section 3. For SAML set `ACP_SAML_IDP_ENTITY_ID`,
`ACP_SAML_IDP_CERT_FILE` (the IdP signing certificate, pinned),
`ACP_SAML_SP_ENTITY_ID` and `ACP_SAML_ACS_URL`; SP metadata is served at
`/sso/saml/metadata`. A verified assertion posted to `/sso/saml/acs` returns a
credential valid for `ACP_SAML_SESSION_MINUTES`. Tenant and roles come from the
`tenant` and `roles` attributes (names configurable; map IdP groups with
`ACP_SAML_ROLE_MAP`). Assertions must be signed. To accept encrypted
assertions, and to sign logout messages, give the service its own RSA key and
certificate with `ACP_SAML_SP_KEY_FILE` and `ACP_SAML_SP_CERT_FILE` (the
certificate is published in the metadata); AES-GCM content encryption under
RSA-OAEP is accepted, CBC and RSA 1.5 are not. Set
`ACP_SAML_IDP_SSO_URL` to let users start at `GET /sso/saml/login`: the request
is single use, expires after `ACP_SAML_REQUEST_TTL_SECONDS` and is bound to the
browser that started it. With `ACP_SAML_ALLOW_UNSOLICITED=false` only answers
to such a request are accepted (no IdP-initiated sign-on). Read the SAML note
in `SECURITY.md` before enabling it.

Single logout: the IdP posts a signed `LogoutRequest` to `/sso/saml/slo`
(`ACP_SAML_SLO_URL` if the public URL differs); every session of that user is
revoked and a `LogoutResponse` is returned, signed when the SP key is set. A
user ends their own sessions with `POST /sso/saml/logout`; with
`ACP_SAML_IDP_SLO_URL` set the answer includes the URL that logs them out at
the IdP as well.

For SCIM, mint a key with role `identity_provisioner` and give it to the IdP as
the bearer token for `https://<host>/scim/v2`. With `ACP_SCIM_ENFORCED=true`,
SSO users must be provisioned and active, and deactivating a user in the IdP
revokes their sessions here immediately. `ACP_SCIM_GROUP_ROLE_MAP` grants roles
from group membership. Filters follow RFC 7644 (`and`, `or`, `not`, grouping,
`emails[type eq "work"]`); `/scim/v2/Bulk` takes up to 500 operations.

## 12. Trusted time, policy trials, approvals

- `ACP_TSA_URL` and `ACP_TSA_CERT_FILE`: each published checkpoint carries an
  RFC 3161 timestamp from that authority. Verify offline with
  `acp-audit-verify ... --tsa-certs tsa.pem --require-timestamps`.
  `ACP_TSA_CRL_FILE` (and `--tsa-crl` offline) adds the issuer's revocation
  list: a token signed by a certificate revoked at the time is refused.
  Refresh the file on the issuer's schedule; nothing downloads it.
  `ACP_TSA_OCSP=true` instead asks the certificate's OCSP responder each time
  a token is made (`ACP_TSA_OCSP_URL` overrides the address in the
  certificate) and stores the signed answer with the checkpoint, so the proof
  travels with the evidence. The issuing CA must be in `ACP_TSA_CERT_FILE`.
  Offline, `--require-tsa-ocsp` refuses a checkpoint without one. Allow the
  responder's host in the network policy.
- Policy trial: `PUT /api/v1/policies {"mode": "shadow", ...}` stores a
  candidate that is evaluated but not enforced. Review
  `GET /api/v1/policies/shadow/report`, then `POST /api/v1/policies/shadow/promote`.
  `ACP_OPA_SHADOW_URL` does the same for a candidate Rego bundle in a second OPA.
- `ACP_APPROVAL_ESCALATE_AFTER_SECONDS` and
  `ACP_APPROVAL_ESCALATION_WEBHOOK_URL`: unanswered approvals are flagged and
  announced. Approvers lend their authority with `POST /api/v1/approvals/delegations`.

## 13. Models, residency and tools

- Register each model (`POST /api/v1/models`) and have someone else approve it
  (`POST /api/v1/models/{id}/approve`). Production refuses to activate or run
  an agent on a model that is not approved.
- `ACP_MODEL_EVALUATION_GATES` makes approval conditional on evidence, by risk
  tier: `{"high": {"task_success": {"min": 0.95}, "harmful_output_rate": {"max": 0.01}}}`.
  Record runs with `POST /api/v1/models/{id}/evaluations`; `GET .../gates` shows
  what is still open. A tier inherits the gates of the tiers below it.
- `ACP_REGION` names the region this deployment runs in. Pin a tenant with
  `PUT /api/v1/tenant/region` (platform_admin): other regions then refuse it,
  and its models and HTTP tools must declare the same region.
- `GET /api/v1/agents/{id}/drift` compares recent behaviour with the agent's
  baseline; the worker records `DriftDetected` in the ledger.
- Output quality: have your reviewers, evaluator or regression suite post
  scores (0 to 1, higher is better) to `POST /api/v1/agents/{id}/quality`.
  When an agent's mean for a metric falls by more than
  `ACP_DRIFT_QUALITY_THRESHOLD` (default 0.1) against its baseline, with at
  least `ACP_DRIFT_QUALITY_MIN_SAMPLES` scores in each period, that is a drift
  signal like the others.
- HTTP tools may only reach hosts in `ACP_TOOL_EGRESS_ALLOWED_HOSTS`. Code tools
  run in a subprocess sandbox and must come from
  `ACP_TOOL_SANDBOX_ALLOWED_MODULES`. For credentials that should exist for one
  call only, give the tool `auth: {"vault": {"dynamic": "database/creds/<role>"}}`
  and allow the path prefix in `ACP_VAULT_DYNAMIC_PATHS`.
- A tool on a remote MCP server is registered with
  `metadata: {"mcp": {"url": ..., "tool": ..., "definition_sha256": ...}, "egress": {"allowed_hosts": [...]}}`.
  Set the digest (of the tool's name, description and input schema as you
  reviewed them) so a server that later changes the tool is refused.

### Qualification

`scripts/validation_kit.py <url> <platform-admin-key>` runs the installation
and operational qualification protocol against the deployment and writes a
record to sign. See `docs/compliance/validation.md`.

## 14. Upgrading

- **From 0.2**: `alembic upgrade head` (the Helm hook does this), then
  `acp-admin reseal` once as the owner role: policy bundles stored by 0.2 carry
  no seal and are refused until an operator vouches for them. Evidence written
  by 0.2 stays readable (except in FIPS mode).
- **From 0.1**: migrate an empty database, then
  `acp-admin upgrade-from-0.1 --source <0.1 URL> --archive-dir <dir>`. It
  verifies and archives the 0.1 ledger, copies the data, seals it, and anchors
  the old chain head in the new ledger. 0.1 clients that still send
  `decided_by` on approvals keep working: the field is ignored and the decision
  is attributed to the authenticated caller. `ACP_JWT_SECRET` has no successor
  by design (a shared HMAC secret cannot give verifiable tokens); delegation
  tokens live 15 minutes, so nothing needs converting.

## 15. Emergency procedures

- Stop an agent, a tenant, or everything:
  `POST /api/v1/killswitch {"scope": "agent|tenant|global", "engaged": true, "agent_id": ..., "reason": ...}`.
  Checked before every tool call; recorded in the audit ledger.
- Revoke a credential: `DELETE /api/v1/api-keys/{id}` (immediate).
- Suspected ledger tampering: `GET /api/v1/audit/verify`, then the offline
  verifier above against the external checkpoints.
