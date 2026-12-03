#!/usr/bin/env bash
# Build a self-contained bundle for installing on a network with no internet.
#
#   scripts/airgap-bundle.sh <version> [output-dir]
#
# Run on a connected machine with docker (and, optionally, helm and cosign).
# The bundle contains:
#   images/*.tar            container images (control plane, OPA, optionally Postgres)
#   chart/*.tgz             the Helm chart (when helm is installed)
#   manifests/              the Kustomize manifests and database roles
#   policies/               the Rego policies shipped in the image
#   signatures/             cosign verification output for the control-plane image
#   images.txt              image references and the digests they were pulled at
#   SHA256SUMS              checksums of every file above
#
# Environment:
#   ACP_IMAGE        control-plane image (default ghcr.io/ekuelkpodar/agent-control-plane:<version>)
#   OPA_IMAGE        default openpolicyagent/opa:1.5.0-static
#   POSTGRES_IMAGE   set to include a Postgres image (e.g. postgres:16-alpine)
#   SKIP_PULL=1      use images already present locally (for locally built images)
#   SKIP_VERIFY=1    do not verify the control-plane image signature with cosign
#   COSIGN_IDENTITY_REGEXP / COSIGN_OIDC_ISSUER   expected signer (see release.yml)
set -euo pipefail

VERSION="${1:?usage: airgap-bundle.sh <version> [output-dir]}"
OUT="${2:-acp-airgap-${VERSION}}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ACP_IMAGE="${ACP_IMAGE:-ghcr.io/ekuelkpodar/agent-control-plane:${VERSION}}"
OPA_IMAGE="${OPA_IMAGE:-openpolicyagent/opa:1.5.0-static}"
POSTGRES_IMAGE="${POSTGRES_IMAGE:-}"
COSIGN_IDENTITY_REGEXP="${COSIGN_IDENTITY_REGEXP:-^https://github.com/ekuelkpodar/agent-control-plane/}"
COSIGN_OIDC_ISSUER="${COSIGN_OIDC_ISSUER:-https://token.actions.githubusercontent.com}"

mkdir -p "$OUT"/{images,chart,manifests,policies,signatures}
: > "$OUT/images.txt"

if [ -z "${SKIP_VERIFY:-}" ]; then
  if ! command -v cosign >/dev/null; then
    echo "cosign is required to verify ${ACP_IMAGE} (or set SKIP_VERIFY=1 and say why)" >&2
    exit 1
  fi
  cosign verify "$ACP_IMAGE" \
    --certificate-identity-regexp "$COSIGN_IDENTITY_REGEXP" \
    --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" > "$OUT/signatures/cosign-verify.json"
  echo "verified signature of $ACP_IMAGE"
else
  echo "signature verification skipped (SKIP_VERIFY=1)" | tee "$OUT/signatures/NOT-VERIFIED.txt"
fi

for image in "$ACP_IMAGE" "$OPA_IMAGE" $POSTGRES_IMAGE; do
  [ -n "${SKIP_PULL:-}" ] || docker pull --quiet "$image" >/dev/null
  file="$(echo "$image" | tr '/:@' '___').tar"
  docker save "$image" -o "$OUT/images/$file"
  digest="$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}' "$image")"
  printf '%s\t%s\t%s\n' "$image" "$digest" "images/$file" >> "$OUT/images.txt"
  echo "saved $image"
done

if command -v helm >/dev/null; then
  helm package "$ROOT/infrastructure/helm/agent-control-plane" --destination "$OUT/chart" >/dev/null
else
  cp -r "$ROOT/infrastructure/helm/agent-control-plane" "$OUT/chart/"
fi
cp -r "$ROOT/infrastructure/kubernetes" "$OUT/manifests/kubernetes"
cp -r "$ROOT/infrastructure/postgres" "$OUT/manifests/postgres"
cp "$ROOT"/integrations/opa/policies/*.rego "$OUT/policies/"
cp "$ROOT/scripts/airgap-load.sh" "$ROOT/docs/deployment/air-gapped.md" "$OUT/"

( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
echo "bundle written to $OUT ($(du -sh "$OUT" | cut -f1)); transfer it with SHA256SUMS intact"
