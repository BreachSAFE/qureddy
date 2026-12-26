#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Per-run zones -> loopback-only CoreDNS -> private QuReddy configuration.
# Sourced by the DANE, DMARC and email import key checks. Each owns its containers.
umask 077
unset QUREDDY_EMAIL_DIR QUREDDY_EMAIL_INBOX
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cli=$(command -v "${QUREDDY_BIN:-$root/.venv/bin/qureddy}") || {
    echo "Set QUREDDY_BIN to the installed QuReddy executable." >&2
    exit 1
}
python=${cli%/*}/python3
lab=$(mktemp -d /tmp/qureddy-email.XXXXXXXX)
dns=
mail=

cleanup_email_lab() {
    local result=$?
    if [[ -n $mail ]]; then docker rm -f "$mail" >/dev/null || result=1; fi
    if [[ -n $dns ]]; then docker rm -f "$dns" >/dev/null || result=1; fi
    rm -rf "$lab"
    exit "$result"
}
trap cleanup_email_lab EXIT
trap 'exit 130' INT TERM
export XDG_CONFIG_HOME="$lab"
dns_config="$lab/qureddy/test-dns.json"
mkdir "$lab/qureddy" "$lab/dns"

start_mail_dns() {
    local port attempt
    local -a bindings=()
    for port in "$@"; do
        bindings+=(-p "127.0.0.1::$port/udp")
    done
    dns=$(docker run -d --pull=always --read-only --user "$(id -u):$(id -g)" \
        -v "$lab/dns:/dns:ro" "${bindings[@]}" \
        coredns/coredns@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26 \
        -conf /dns/Corefile)
    for ((attempt = 0; attempt < 50; attempt++)); do
        if docker logs "$dns" 2>&1 | grep -q '^CoreDNS-'; then return 0; fi
        sleep 0.1
    done
    echo "Loopback CoreDNS failed to start." >&2
    return 1
}

local_port() {
    local binding
    binding=$(docker port "$1" "$2")
    [[ $binding =~ ^127\.0\.0\.1:[0-9]+$ ]] || return 1
    echo "${binding##*:}"
}
