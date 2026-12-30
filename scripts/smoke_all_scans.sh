#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Run the real scan families documented by `qureddy scan --help`.
#
# Network scans may report a target failure (exit 2), but every
# machine-readable result must still parse and carry a canonical scan status.
# Artifact/image lanes are explicit skips when their external tool or image
# target is not available; an unavailable dependency is never reported as a
# successful scan.

set -u -o pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
timeout_seconds=${QUREDDY_SMOKE_TIMEOUT:-100}
artifact_timeout_seconds=${QUREDDY_SMOKE_ARTIFACT_TIMEOUT:-300}
wallet_address=${QUREDDY_SMOKE_WALLET:-1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa}
image_reference=${QUREDDY_SMOKE_IMAGE:-}
runner_image=${QUREDDY_SMOKE_RUNNER_IMAGE:-}
python_bin=${QUREDDY_PYTHON:-python3.15}
verbosity=()

# Use a stable Python 3.15 patch release explicitly. `uv --python 3.15` can
# select a locally installed pre-release (for example 3.15.0a2), which lacks
# runtime features expected by the locked packaging toolchain.
uv_python_version=${QUREDDY_UV_PYTHON_VERSION:-3.15.3}
uv_python=(--python "$uv_python_version")

while (( $# > 0 )); do
    case "$1" in
        --v|--vv|--vvv|--verbose)
            verbosity=("$1")
            shift
            ;;
        --container)
            if (( $# < 2 )); then
                printf '%s requires an image reference\n' "$1" >&2
                exit 4
            fi
            runner_image=$2
            shift 2
            ;;
        --help|-h)
            printf 'Usage: %s [--v|--vv|--vvv] [--container IMAGE]\n' "$0"
            printf 'Run every QuReddy scan family and validate machine projections.\n'
            printf 'Container mode always uses docker run --pull=always.\n'
            exit 0
            ;;
        *)
            printf 'Usage: %s [--v|--vv|--vvv] [--container IMAGE]\n' "$0" >&2
            exit 4
            ;;
    esac
done

if ! [[ "$timeout_seconds" =~ ^[1-9][0-9]*$ ]]; then
    printf 'QUREDDY_SMOKE_TIMEOUT must be a positive integer\n' >&2
    exit 4
fi
if ! [[ "$artifact_timeout_seconds" =~ ^[1-9][0-9]*$ ]]; then
    printf 'QUREDDY_SMOKE_ARTIFACT_TIMEOUT must be a positive integer\n' >&2
    exit 4
fi

# Container runs also use the host interpreter to validate output.
if ! "$python_bin" -I -c 'import sys; sys.exit(sys.version_info < (3, 15) or sys.version_info.releaselevel != "final")'; then
    printf 'Set QUREDDY_PYTHON to a stable Python 3.15 or newer executable.\n' >&2
    exit 3
fi

tmp_parent=${TMPDIR:-/tmp}
run_root=$(mktemp -d "${tmp_parent%/}/qureddy-all-scans.XXXXXX") || exit 3
# The container runs as the unprivileged `qureddy` user.  This directory is
# disposable and only holds scan artifacts, so make the explicit mount writable
# by that container user on Docker Desktop and native Docker hosts alike.
chmod 0777 "$run_root" || exit 3
cleanup() { rm -r -- "$run_root"; }
trap cleanup EXIT

failures=0
runs=0
skips=0

fail() {
    failures=$((failures + 1))
    printf 'FAIL  %s\n' "$1" >&2
}

run_qureddy() {
    if [[ -n "$runner_image" ]]; then
        docker run --pull=always --rm "$runner_image" "$@"
    else
        uv run --locked "${uv_python[@]}" qureddy "$@"
    fi
}

run_qureddy_with_repo_mount() {
    if [[ -n "$runner_image" ]]; then
        docker run --pull=always --rm \
            -v "$repo_root:/scan:ro" \
            -v "$run_root:/out" \
            "$runner_image" "$@"
    else
        uv run --locked "${uv_python[@]}" qureddy "$@"
    fi
}

run_qureddy_with_docker_socket() {
    if [[ -n "$runner_image" ]]; then
        docker run --pull=always --rm --group-add 0 \
            -v /var/run/docker.sock:/var/run/docker.sock:ro \
            -v "$run_root:/out" \
            "$runner_image" "$@"
    else
        uv run --locked "${uv_python[@]}" qureddy "$@"
    fi
}

skip() {
    skips=$((skips + 1))
    printf 'SKIP  %s\n' "$1"
}

validate_scan_json() {
    "$python_bin" - "$1" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
scan = payload.get("scan")
if not isinstance(scan, dict) or not scan.get("status"):
    raise SystemExit("missing scan.status")
if payload.get("schema_version") != "qureddy.scan.v2":
    raise SystemExit("unexpected schema_version")
print(f"status={scan['status']} scanner_version={scan.get('scanner_version', '?')}")
PY
}

run_endpoint() {
    local label=$1 scanner=$2 target=$3
    shift 3
    local output="$run_root/${label}.json"
    local error="$run_root/${label}.stderr"
    runs=$((runs + 1))
    printf 'RUN   %-8s %s\n' "$scanner" "$target"
    run_qureddy scan "$scanner" "$target" \
        --format json --timeout "$timeout_seconds" "${verbosity[@]+"${verbosity[@]}"}" "$@" \
        > >(tee "$output") 2> >(tee "$error" >&2)
    local rc=$?
    if ! summary=$(validate_scan_json "$output" 2>&1); then
        fail "$scanner $target: invalid JSON result ($summary)"
        return
    fi
    if (( rc != 0 && rc != 2 )); then
        fail "$scanner $target: unexpected exit $rc"
        return
    fi
    printf 'PASS  %-8s rc=%s %s\n' "$scanner" "$rc" "$summary"
}

run_wallet() {
    local output="$run_root/wallet.json"
    local error="$run_root/wallet.stderr"
    runs=$((runs + 1))
    printf 'RUN   wallet   %s\n' "$wallet_address"
    run_qureddy scan wallet "$wallet_address" --format json \
        "${verbosity[@]+"${verbosity[@]}"}" > >(tee "$output") 2> >(tee "$error" >&2)
    local rc=$?
    if ! summary=$(validate_scan_json "$output" 2>&1); then
        fail "wallet $wallet_address: invalid JSON result ($summary)"
        return
    fi
    if (( rc != 0 && rc != 2 )); then
        fail "wallet $wallet_address: unexpected exit $rc"
        return
    fi
    printf 'PASS  wallet   rc=%s %s\n' "$rc" "$summary"
}

run_projection() {
    local format=$1 scanner=$2 target=$3
    local output="$run_root/${scanner}-${format}.out"
    local error="$run_root/${scanner}-${format}.stderr"
    printf 'RUN   %-8s %s format=%s\n' "$scanner" "$target" "$format"
    run_qureddy scan "$scanner" "$target" --format "$format" \
        --timeout "$timeout_seconds" "${verbosity[@]+"${verbosity[@]}"}" \
        > >(tee "$output") 2> >(tee "$error" >&2)
    local rc=$?
    if (( rc != 0 )); then
        fail "$scanner $target format=$format: exit $rc"
        return
    fi
    if ! "$python_bin" - "$format" "$output" <<'PY'
import json
import sys
from pathlib import Path

format_name, filename = sys.argv[1:]
text = Path(filename).read_text(encoding="utf-8")
if not text.strip():
    raise SystemExit("empty output")
if format_name in {"jsonl", "nuclei"}:
    records = [json.loads(line) for line in text.splitlines() if line.strip()]
    if not records:
        raise SystemExit("no JSONL records")
elif format_name == "cbom":
    payload = json.loads(text)
    if payload.get("bomFormat") != "CycloneDX":
        raise SystemExit("not a CycloneDX CBOM")
PY
    then
        fail "$scanner $target format=$format: output validation failed"
        return
    fi
    printf 'PASS  %-8s format=%s\n' "$scanner" "$format"
}

printf 'QuReddy all-scan smoke\n'
printf 'repo=%s timeout=%ss artifact_timeout=%ss\n' \
    "$repo_root" "$timeout_seconds" "$artifact_timeout_seconds"
if [[ -n "$runner_image" ]]; then
    printf 'runner=container image=%s pull=always\n' "$runner_image"
else
    printf 'runner=workspace uv\n'
fi
printf 'version='; run_qureddy --version

for scanner in tls ssh ike wallet dir image; do
    if run_qureddy scan "$scanner" --help >/dev/null 2>&1; then
        printf 'HELP  %-8s pass\n' "$scanner"
    else
        fail "scan $scanner --help"
    fi
done

run_endpoint tls_badssl tls badssl.com:443
run_endpoint ssh_github ssh github.com
if [[ -n "${QUREDDY_IKE_LIVE_TARGET:-}" ]]; then
    run_endpoint ike_live ike "$QUREDDY_IKE_LIVE_TARGET" --nat-t
else
    skip "ike: set QUREDDY_IKE_LIVE_TARGET to an authorized gateway"
fi
run_wallet

# Exercise the documented machine projections on one stable endpoint.
run_projection jsonl ssh github.com
run_projection nuclei ssh github.com
run_projection cbom ssh github.com

if [[ -n "$runner_image" ]] || command -v cbomkit-theia >/dev/null 2>&1; then
    artifact_output="$run_root/directory.cdx.json"
    runs=$((runs + 1))
    printf 'RUN   dir      %s\n' "$repo_root"
    if [[ -n "$runner_image" ]]; then
        dir_target=/scan
        dir_output=/out/directory.cdx.json
    else
        dir_target=$repo_root
        dir_output=$artifact_output
    fi
    run_qureddy_with_repo_mount scan dir "$dir_target" --timeout "$artifact_timeout_seconds" \
        --output "$dir_output" >"$run_root/dir.stdout" 2>"$run_root/dir.stderr"
    rc=$?
    if (( rc != 0 )) || ! "$python_bin" - "$artifact_output" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if payload.get("bomFormat") != "CycloneDX":
    raise SystemExit("not a CycloneDX CBOM")
PY
    then
        fail "dir $repo_root: exit $rc or invalid CBOM"
    else
        printf 'PASS  dir      rc=0 CycloneDX CBOM\n'
    fi
else
    skip 'dir: cbomkit-theia is not installed'
fi

if [[ -n "$image_reference" ]]; then
    if [[ -n "$runner_image" ]] || command -v cbomkit-theia >/dev/null 2>&1; then
        runs=$((runs + 1))
        printf 'RUN   image    %s\n' "$image_reference"
        if [[ -n "$runner_image" ]]; then
            image_output=/out/image.cdx.json
        else
            image_output="$run_root/image.cdx.json"
        fi
        run_qureddy_with_docker_socket scan image "$image_reference" \
            --timeout "$artifact_timeout_seconds" \
            --output "$image_output" >"$run_root/image.stdout" 2>"$run_root/image.stderr"
        rc=$?
        if (( rc != 0 )) || ! "$python_bin" - "$run_root/image.cdx.json" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if payload.get("bomFormat") != "CycloneDX":
    raise SystemExit("not a CycloneDX CBOM")
PY
        then
            fail "image $image_reference: exit $rc or invalid CBOM"
        else
            printf 'PASS  image    rc=0 CycloneDX CBOM\n'
        fi
    else
        skip "image $image_reference: cbomkit-theia is not installed"
    fi
else
    skip 'image: set QUREDDY_SMOKE_IMAGE to run an OCI image scan'
fi

printf 'RESULT runs=%s skips=%s failures=%s\n' "$runs" "$skips" "$failures"
if (( failures != 0 )); then
    exit 1
fi
