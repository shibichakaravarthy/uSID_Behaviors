#!/usr/bin/env bash
# Build frr-usid:10.6.0 (Alpine-based, ISIS SRv6 auto-install suppressed).
# Run from anywhere — script locates the repo root automatically.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
DOCKERFILE="$SCRIPT_DIR/Dockerfile"
IMAGE="frr-usid"
TAG="10.6.0"

echo ">>> Repo root : $REPO_ROOT"
echo ">>> Dockerfile: $DOCKERFILE"
echo ">>> Target    : ${IMAGE}:${TAG}"
echo ""

docker build \
    --file    "$DOCKERFILE" \
    --tag     "${IMAGE}:${TAG}" \
    --tag     "${IMAGE}:latest" \
    "$REPO_ROOT"

echo ""
echo ">>> Build complete: ${IMAGE}:${TAG}"
echo "    Size   : $(docker image inspect ${IMAGE}:${TAG} --format '{{.Size}}' | numfmt --to=si)B"
echo "    Verify : docker run --rm ${IMAGE}:${TAG} /usr/lib/frr/isisd --version"
