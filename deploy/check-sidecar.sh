#!/usr/bin/env bash
# Build and verify FROM scratch sidecar image (linux/amd64) matching CI.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

command -v docker >/dev/null 2>&1 || { echo "check-sidecar: docker is required" >&2; exit 1; }

docker buildx build --platform linux/amd64 --provenance=false --sbom=false --load \
  -f deploy/sidecar/Dockerfile.sidecar -t hogman-sidecar:local .
img_user="$(docker inspect -f '{{.Config.User}}' hogman-sidecar:local)"
[ "$img_user" = "65532:65532" ] || { echo "unexpected sidecar User: $img_user" >&2; exit 1; }
if docker run --rm --entrypoint /bin/sh hogman-sidecar:local -c true >/dev/null 2>&1; then
  echo "sidecar image unexpectedly contains /bin/sh" >&2
  exit 1
fi
docker run --rm hogman-sidecar:local --version
