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
    stop_service
    test_legacy_headlines
}

test_legacy_headlines() {
    # A disposable, loopback-only listener isolates each protocol without a public dependency.
    "$timeout_cmd" 30 "$openssl" req -x509 -newkey rsa:2048 -noenc -days 1 \
        -subj /CN=localhost -addext subjectAltName=IP:127.0.0.1 \
        -keyout "$work/keys/versions.key" -out "$work/versions.pem" </dev/null 2>"$work/req.log"
    check_legacy_headline tls10 'TLS 1.0' -no_tls1_1
    check_legacy_headline tls11 'TLS 1.1' -no_tls1
    check_legacy_headline both 'TLS 1.0 and TLS 1.1'
    check_legacy_headline neither '' -no_tls1 -no_tls1_1
    rm "$work/keys/versions.key"
}

check_legacy_headline() {
    local label="protocol-$1" expected=$2 port
    shift 2
    "$openssl" s_server -accept 127.0.0.1:0 -cert "$work/versions.pem" \
        -key "$work/keys/versions.key" -cipher 'ECDHE-RSA-AES128-SHA:@SECLEVEL=0' \
        -quiet -www "$@" </dev/null >"$work/$label.server" 2>&1 &
    service_pid=$!
    port=$(wait_for_port "$service_pid")
    SSL_CERT_FILE="$work/versions.pem" run_bundle "$label" tls "127.0.0.1:$port" \
        --openssl "$openssl" --skip-legacy-openssl
    stop_service
    jq -e --arg expected "$expected" --slurpfile bom "$work/$label/scan.cdx.json" '
        .summary.interpretation as $i |
        [.findings[] | select(.rule_id == "tls.legacy.protocol_offered")] as $old |
        all($old[]; .title == (.protocol_version + " offered")) and
        ([$bom[0] | .. | objects | select(.name? == "qureddy:scan.headline").value] == [$i.headline]) and
        if $expected == "" then
            ($old | length) == 0 and ($i.headline | test("TLS 1\\.[01]") | not)
        else
            ($old | length) == ($expected | split(" and ") | length) and
            $i.headline == ("The server still accepts " + $expected + ", exposing clients to legacy security risks") and
            $i.recommended_action == $i.display.evaluation.recommended_action
        end
    ' "$work/$label/scan.json" >/dev/null || die "$label headline, action or finding identity"
    say "PASS  $label headline and finding titles"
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
