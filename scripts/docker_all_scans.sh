#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
#
# Run the Docker-first QuReddy smoke suite. Every scan invocation uses
# --pull=always so the selected image cannot silently come from a stale local
# cache.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
IMAGE="${QUREDDY_DOCKER_IMAGE:-docker.io/breachsafe/qureddy:latest}"
IMAGE_TARGET="${QUREDDY_SMOKE_IMAGE_TARGET:-nginx:latest}"
TLS_TARGET="${QUREDDY_SMOKE_TLS_TARGET:-tls-v1-2.badssl.com:1012}"
PULL_POLICY="${QUREDDY_DOCKER_PULL:-always}"
VERBOSE="${QUREDDY_DOCKER_VERBOSE:-1}"
COMMANDS=0
FAILURES=0

case "$PULL_POLICY" in
  always|missing|never) ;;
  *) echo "QUREDDY_DOCKER_PULL must be always, missing, or never" >&2; exit 4 ;;
esac

case "$VERBOSE" in
  0|1) ;;
  *) echo "QUREDDY_DOCKER_VERBOSE must be 0 or 1" >&2; exit 4 ;;
esac

run_qureddy() {
  COMMANDS=$((COMMANDS + 1))
  docker_args=(--pull="$PULL_POLICY" --rm "$IMAGE")
  command_args=("$@")
  if [[ "$VERBOSE" == 1 && "${command_args[0]}" == scan ]]; then
    command_args+=(--vvv)
  fi
  printf '\n=== docker run --pull=%s %s %s ===\n' "$PULL_POLICY" "$IMAGE" "${command_args[*]}" >&2
  if docker run "${docker_args[@]}" "${command_args[@]}"; then
    return 0
  else
    rc=$?
  fi
  FAILURES=$((FAILURES + 1))
  printf 'FAIL command=%s rc=%s\n' "$*" "$rc" >&2
  return 0
}

run_direct() {
  local description="$1"
  shift
  printf '\n=== %s ===\n' "$description" >&2
  COMMANDS=$((COMMANDS + 1))
  if "$@"; then
    return 0
  else
    rc=$?
  fi
  FAILURES=$((FAILURES + 1))
  printf 'FAIL command=%s rc=%s\n' "$description" "$rc" >&2
  return 0
}

echo "QuReddy Docker all-command smoke"
echo "image=$IMAGE"
echo "artifact_image=$IMAGE_TARGET"
echo "tls_target=$TLS_TARGET"
echo "pull_policy=$PULL_POLICY"
echo "verbose=$VERBOSE"

printf '\n=== docker pull %s ===\n' "$IMAGE"
if [[ "$PULL_POLICY" == always ]]; then
  if ! docker pull --quiet "$IMAGE"; then
    FAILURES=$((FAILURES + 1))
    echo "FAIL docker pull $IMAGE" >&2
  fi
else
  echo "skipped (pull policy is $PULL_POLICY)"
fi

run_qureddy --version
run_qureddy scan tls "$TLS_TARGET"
run_qureddy scan tls "$TLS_TARGET" --format json
run_qureddy scan ssh github.com
if [[ -n "${QUREDDY_IKE_LIVE_TARGET:-}" ]]; then
    run_qureddy scan ike "$QUREDDY_IKE_LIVE_TARGET" --nat-t
else
    printf 'SKIP  ike: set QUREDDY_IKE_LIVE_TARGET to an authorized gateway\n' >&2
fi
run_qureddy scan wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa

dir_args=(--pull="$PULL_POLICY" --rm)
run_direct "docker run --pull=$PULL_POLICY $IMAGE scan dir /scan" docker run "${dir_args[@]}" \
  -v "$REPO_ROOT:/scan:ro" \
  "$IMAGE" scan dir /scan

if [[ "$PULL_POLICY" == never ]]; then
  echo "skipped image pull (pull policy is never)"
elif ! docker pull --quiet "$IMAGE_TARGET"; then
  FAILURES=$((FAILURES + 1))
  echo "FAIL docker pull $IMAGE_TARGET" >&2
fi
docker_gid="$(stat -c '%g' /var/run/docker.sock 2>/dev/null || stat -f '%g' /var/run/docker.sock)"
image_args=(--pull="$PULL_POLICY" --rm --group-add "$docker_gid")
run_direct "docker run --pull=$PULL_POLICY $IMAGE scan image $IMAGE_TARGET" docker run "${image_args[@]}" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  "$IMAGE" scan image "$IMAGE_TARGET"

printf '\nRESULT docker_commands=%s failures=%s\n' "$COMMANDS" "$FAILURES"
exit "$FAILURES"
