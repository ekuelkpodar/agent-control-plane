# Air-gapped installation

Everything the control plane needs at run time is in its container image:
Python dependencies (hash-pinned), database migrations, the database role
script and the Rego policies. It makes no outbound call on its own. What it
connects to is what you configure: PostgreSQL, OPA (a sidecar by default),
Vault, your identity provider, a timestamp authority, and tool endpoints.

## 1. Build the bundle (connected side)

```bash
scripts/airgap-bundle.sh 0.3.0            # writes ./acp-airgap-0.3.0/
```

Needs `docker`, and `cosign` to verify the image signature before it is
bundled (`SKIP_VERIFY=1` skips this and records the fact in the bundle).
`helm` is optional; without it the chart is copied unpackaged.
Set `POSTGRES_IMAGE=postgres:16-alpine` to include a database image.

The bundle holds the images as tar files, the Helm chart, the Kustomize
manifests, the Rego policies, the cosign verification output, `images.txt`
(what was pulled, at which digest) and `SHA256SUMS`.

## 2. Transfer

Move the directory by whatever your process allows. `SHA256SUMS` travels with
it. For stronger assurance, sign `SHA256SUMS` with your own key before transfer
and verify that signature on the other side.

## 3. Load (disconnected side)

```bash
cd acp-airgap-0.3.0
./airgap-load.sh registry.internal.example/acp
```

This verifies every checksum and stops on a mismatch, then loads, retags and
pushes the images to your registry. `NO_PUSH=1` loads and retags only.

## 4. Install

```bash
helm install acp chart/agent-control-plane-0.3.0.tgz -n acp --create-namespace \
  --set global.imageRegistry=registry.internal.example/acp \
  -f your-values.yaml
```

Then follow [production.md](production.md) from "Database" onwards. Settings
that matter without internet access:

| Need | Setting |
| --- | --- |
| OIDC keys without reaching the IdP's JWKS URL | `ACP_OIDC_JWKS_JSON` (inline JWKS) |
| SAML | certificates are pinned from a file; nothing is fetched |
| Trusted timestamps | point `ACP_TSA_URL` at an internal RFC 3161 authority, or leave unset |
| Tool egress | `ACP_TOOL_EGRESS_ALLOWED_HOSTS` lists the only hosts HTTP tools may call |
| Telemetry | leave `OTEL_EXPORTER_OTLP_ENDPOINT` unset or point it at an internal collector |

## Updating

Build a new bundle for the new version, load it, `helm upgrade`. The migration
hook runs first. Vulnerability data for scanning the images offline (for
example a Trivy database mirror) is outside this bundle.

## What has and has not been exercised

CI builds the bundle from the image it just built, loads it back under a new
registry prefix, and confirms a tampered bundle is rejected. It does not push
to a registry or install from one, and it skips signature verification because
CI images are unsigned. A full disconnected install has not been performed.
