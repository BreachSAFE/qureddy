#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Run the Docker-first QuReddy smoke suite. Every scan invocation uses
# --pull=always so the selected image cannot silently come from a stale local
# cache.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
IMAGE="${QUREDDY_DOCKER_IMAGE:-docker.io/breachsafe/qureddy:latest}"
IMAGE_TARGET="${QUREDDY_SMOKE_IMAGE_TARGET:-nginx:latest}"

run_qureddy() {
  printf '\n=== docker run --pull=always %s %s ===\n' "$IMAGE" "$*" >&2
  docker run --pull=always --rm "$IMAGE" "$@"
}

echo "QuReddy Docker all-command smoke"
echo "image=$IMAGE"
echo "artifact_image=$IMAGE_TARGET"

printf '\n=== docker pull %s ===\n' "$IMAGE"
docker pull --quiet "$IMAGE"

run_qureddy --version
run_qureddy scan tls badssl.com:443
run_qureddy scan tls badssl.com:443 --format json
run_qureddy scan ssh github.com
run_qureddy scan ike public-vpn-114.opengw.net --nat-t
run_qureddy scan wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa

printf '\n=== docker run --pull=always %s scan dir /scan ===\n' "$IMAGE" >&2
docker run --pull=always --rm \
  -v "$REPO_ROOT:/scan:ro" \
  "$IMAGE" scan dir /scan

docker pull --quiet "$IMAGE_TARGET"
docker_gid="$(stat -c '%g' /var/run/docker.sock 2>/dev/null || stat -f '%g' /var/run/docker.sock)"
printf '\n=== docker run --pull=always %s scan image %s ===\n' "$IMAGE" "$IMAGE_TARGET" >&2
docker run --pull=always --rm --group-add "$docker_gid" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  "$IMAGE" scan image "$IMAGE_TARGET"

printf '\nRESULT docker_commands=8 failures=0\n'
