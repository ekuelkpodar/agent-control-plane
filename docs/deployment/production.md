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

## 9. Emergency procedures

- Stop an agent, a tenant, or everything:
  `POST /api/v1/killswitch {"scope": "agent|tenant|global", "engaged": true, "agent_id": ..., "reason": ...}`.
  Checked before every tool call; recorded in the audit ledger.
- Revoke a credential: `DELETE /api/v1/api-keys/{id}` (immediate).
- Suspected ledger tampering: `GET /api/v1/audit/verify`, then the offline
  verifier above against the external checkpoints.
