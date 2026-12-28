#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0

test_tls() {
    local port
    "$timeout_cmd" 30 "$openssl" req -x509 -newkey ML-DSA-87 -noenc -days 1 \
        -subj /CN=localhost -keyout "$work/keys/local.key" -out "$work/local.pem" </dev/null
    "$openssl" s_server -accept 127.0.0.1:0 -cert "$work/local.pem" -key "$work/keys/local.key" \
        -quiet -www </dev/null >"$work/server.log" 2>&1 &
    service_pid=$!
    port=$(wait_for_port "$service_pid")
    rm "$work/keys/local.key"
    run_bundle local-tls tls "127.0.0.1:$port" --openssl "$openssl" --skip-legacy-openssl
    check_tls_result "$work/local-tls"
}

check_tls_result() {
    jq -e --slurpfile lines "$1/scan.jsonl" '
        (.evidence | INDEX(.id)) as $items |
        [.summary.quscore.factors[].source | select(. != null)] as $refs |
        .summary.quscore.scope == "session" and .summary.quscore.method == "quscore-tls-v2" and
        (.summary.quscore.score | type) == "number" and
        ($refs | length) > 0 and all($refs[]; $items[.] != null) and
        .scan.total_attempts > 0 and .scan.total_attempts == $lines[-1].total_attempts and
        all(.dependencies[]; .name != "openssl-legacy") and
        any(.coverage[]; .runtime == "openssl-legacy" and .state == "not_run" and
            .reason == "skipped_by_request" and .failure_category == null)
    ' "$1/scan.json" >/dev/null || die "TLS score sources, attempts or legacy coverage disagree"
    grep -qi 'skipped by request' "$1/scan.rich.txt" || die "Saved Rich omits legacy coverage warning"
    say 'PASS  TLS evidence, attempts and explicit legacy skip across JSON, JSONL and Rich'
}
