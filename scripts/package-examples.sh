#!/bin/sh
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Package a local image's public examples and two fresh, validated CLI runs.
set -eu
cd "$(dirname "$0")/.."
if [ "$#" -ne 1 ]; then
  echo "Usage: sh scripts/package-examples.sh LOCAL_IMAGE" >&2
  exit 4
fi
image=$(docker image inspect --format '{{.Id}}' "$1")
mkdir -p dist
stage=$(mktemp -d dist/.examples.XXXXXXXX)
container=
cleanup_examples() {
  if [ -n "$container" ]; then docker rm -f "$container" >/dev/null || true; fi
  rm -rf "$stage"
}
trap cleanup_examples EXIT
trap 'exit 1' HUP INT TERM
mkdir "$stage/runs"

# Copy from a stopped container so the host never needs to grant UID 1000 write access.
capture_example() {
  name=$1 scanner=$2 target=$3
  shift 3
  container=$(docker create --pull=never --network none "$image" scan "$scanner" "$@" --output-dir /tmp/run)
  docker start --attach "$container"
  test "$(docker wait "$container")" = 0
  docker cp "$container:/tmp/run" "$stage/runs/$name"
  if [ "$name" = email ]; then
    docker cp "$container:/tests/artifacts" "$stage/examples"
    diff -r tests/artifacts/reports "$stage/examples/reports"
  fi
  docker rm "$container" >/dev/null
  container=
  uv run --offline --locked python scripts/validate_output_bundle.py \
    --run-dir "$stage/runs/$name" --scanner "$scanner" --target "$target"
}

capture_example email email qureddy.test /tests/artifacts/email/delivery.json --offline
chain=/tests/artifacts/certs/two_cert_chain.pem
capture_example certificates cert "$chain" "$chain"

COPYFILE_DISABLE=1 tar -czf "$stage/pack.tar.gz" -C "$stage" examples runs
mv "$stage/pack.tar.gz" dist/qureddy-examples.tar.gz
echo "Saved dist/qureddy-examples.tar.gz from $image"
