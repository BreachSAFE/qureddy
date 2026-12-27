#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Fresh local inputs -> locked QuReddy CLI -> linked findings in each output.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
export NO_COLOR=1 COLUMNS=160
unset PYTHONPATH

say() { printf '%s\n' "$*"; }
die() { printf 'FAIL  %s\n' "$*" >&2; exit 1; }
require_tool() { command -v "$1" >/dev/null || die "Missing executable: $1"; }

stop_service() {
    if [[ -n "$service_pid" ]]; then
        kill "$service_pid" 2>/dev/null || true
        wait "$service_pid" 2>/dev/null || true
        service_pid=
    fi
}

cleanup() {
    stop_service
    if [[ -d "$work/keys" ]]; then rm -r -- "$work/keys"; fi
    if [[ ${QUREDDY_KEEP_SMOKE_ARTIFACTS:-0} == 1 ]]; then
        say "Reports retained in $work"
    else
        rm -r -- "$work"
    fi
}

# Port zero lets the kernel choose a free port atomically. Only use the
# loopback listener owned by this test's child process.
wait_for_port() {
    local pid=$1 port attempt
    for ((attempt=0; attempt<60; attempt++)); do
        kill -0 "$pid" 2>/dev/null || die "Local service exited during startup"
        port=$(lsof -nP -a -p "$pid" -iTCP -sTCP:LISTEN -Fn 2>/dev/null |
            sed -n 's/^n127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p') || port=
        if [[ $port =~ ^[0-9]+$ ]]; then
            printf '%s\n' "$port"
            return
        fi
        sleep 0.1
    done
    die "Local service did not bind a single loopback port"
}

find_openssl() {
    local candidate
    if [[ -n ${QUREDDY_OPENSSL:-} ]]; then
        command -v "$QUREDDY_OPENSSL" || die 'Cannot find QUREDDY_OPENSSL'
        return
    fi
    for candidate in openssl /opt/homebrew/opt/openssl@3.5/bin/openssl /usr/local/opt/openssl@3.5/bin/openssl; do
        if "$candidate" version 2>/dev/null | grep -q '^OpenSSL 3\.5\.'; then
            command -v "$candidate"
            return
        fi
    done
    die 'Set QUREDDY_OPENSSL to the supported OpenSSL 3.5.x executable'
}

source scripts/cli-regressions/bundle.sh
source scripts/cli-regressions/cert.sh
source scripts/cli-regressions/theia.sh
source scripts/cli-regressions/tls.sh
source scripts/cli-regressions/wallet.sh

suite=${1:-all}
case "$suite" in
    cert|wallet|tls|theia|all) ;;
    *) die "Usage: $0 [cert|wallet|tls|theia|all]" ;;
esac
[[ $# -le 1 ]] || die 'Select a single suite or all'
for tool in uv jq; do require_tool "$tool"; done
if [[ "$suite" != theia ]]; then
    require_tool ruby
    ruby -rcsv -rjson -e '' || die 'Ruby CSV and JSON libraries are required'
fi
timeout_cmd=$(command -v timeout || command -v gtimeout) || die 'Install timeout or gtimeout'
if [[ "$suite" != cert && "$suite" != theia ]]; then require_tool lsof; fi
anvil=${ANVIL_BIN:-anvil}
if [[ "$suite" == all || "$suite" == wallet ]]; then
    require_tool curl
    command -v "$anvil" >/dev/null || die 'Install Anvil or point ANVIL_BIN at its executable'
fi
if [[ "$suite" != wallet ]]; then
    openssl=$(find_openssl)
    say "$("$openssl" version)"
fi
work=$(mktemp -d "${TMPDIR:-/tmp}/qureddy-regressions.XXXXXXXX")
labels=()
service_pid=
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
mkdir "$work/keys"
uv run --locked qureddy --version
# Explicit opt-in because this suite starts Docker and pushes to its own registry.
if [[ "$suite" == theia ]]; then test_theia; exit 0; fi
if [[ "$suite" == all || "$suite" == cert ]]; then test_cert; fi
if [[ "$suite" == all || "$suite" == tls ]]; then test_tls; stop_service; fi
if [[ "$suite" == all || "$suite" == wallet ]]; then test_wallet; stop_service; fi
check_exports
say "PASS  $suite CLI regressions"
