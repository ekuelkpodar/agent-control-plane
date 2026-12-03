#!/usr/bin/env bash
# Load an air-gap bundle into an internal registry. Run from inside the bundle.
#
#   ./airgap-load.sh <registry-prefix>      e.g. registry.internal.example/acp
#
# Verifies SHA256SUMS first and stops on any mismatch. Then loads each image,
# retags it under the prefix and pushes it. Set NO_PUSH=1 to load and retag only.
# Afterwards install with:
#   helm install acp chart/agent-control-plane-*.tgz --set global.imageRegistry=<registry-prefix>
set -euo pipefail

REGISTRY="${1:?usage: airgap-load.sh <registry-prefix>}"
REGISTRY="${REGISTRY%/}"
cd "$(dirname "${BASH_SOURCE[0]}")"

sha256sum --check --quiet SHA256SUMS
echo "checksums verified"
[ ! -f signatures/NOT-VERIFIED.txt ] || echo "WARNING: the image signature was not verified when this bundle was built" >&2

while IFS=$'\t' read -r image _digest file; do
  docker load --quiet -i "$file" >/dev/null
  name="${image##*/}"                 # repository[:tag] without registry and path
  target="${REGISTRY}/${name}"
  docker tag "$image" "$target"
  [ -n "${NO_PUSH:-}" ] || docker push --quiet "$target" >/dev/null
  echo "$image -> $target"
done < images.txt
