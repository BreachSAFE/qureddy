#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Run from any directory. Mount only the lab driver and an empty evidence directory.
set -euo pipefail
umask 077

if [[ $# -gt 1 || ${1:-} == --help ]]; then
  echo 'Usage: scripts/run-tls-policy-lab.sh [existing-output-parent]'
  [[ $# -le 1 ]] && exit 0
  exit 2
fi

here=$(cd -- "$(dirname -- "$0")" && pwd -P)
parent=$(cd -- "${1:-${TMPDIR:-/tmp}}" && pwd -P)
out=$(mktemp -d "$parent/qureddy-tls.XXXXXXXX")
printf 'Evidence directory: %s\n' "$out"

docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:rw,nosuid,nodev,mode=1777,size=128m --env HOME=/tmp \
  --mount "type=bind,source=$here/tls_policy_lab.py,target=/lab.py,readonly" \
  --mount "type=bind,source=$out,target=/out" \
  --entrypoint python docker.io/breachsafe/qureddy:latest -I -B -u /lab.py
