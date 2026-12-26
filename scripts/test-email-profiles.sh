#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Captured local delivery -> isolated domain profile -> CLI and jq assertions.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
profile=$(mktemp -d)
trap 'rm -rf -- "$profile"' EXIT
export QUREDDY_EMAIL_DIR="$profile"
fixture=tests/fixtures/email
mkdir "$profile/keys"
cp "$fixture/delivery-key.txt" "$profile/keys/delivery._domainkey.qureddy.test.txt"
cp "$fixture/arc-key.txt" "$profile/keys/arc._domainkey.qureddy.test.txt"

scan_email() {
    uv run --locked python -m qureddy scan email "$@"
}

check_email() {
    local label=$1 expect=$2
    shift 2
    scan_email "$@" --format json > "$profile/scan.json"
    jq -e "$expect" "$profile/scan.json" >/dev/null
    printf 'PASS  %s\n' "$label"
}

# A receipt is a trusted file. Stdin remains untrusted original message bytes.
jq '.local.contacts.tls_reports = ["https://reports.example/tls"]' \
    "$fixture/delivery.json" > "$profile/qureddy.test.json"
check_email '#1580 HTTPS TLS-RPT accepts the URI and exports only its origin' \
    'any(.evidence[]; .email.contacts.tls_reports == ["https://reports.example"])' \
    qureddy.test </dev/null
check_email '#1611 domain profile grades the saved delivery' \
    '.summary.quscore | .scope == "delivery" and .score == 725' qureddy.test </dev/null
check_email '#1640 configured key verifies the original message' \
    '.summary.quscore | .dkim == ["pass"] and .score == 606' "$fixture/delivery.eml"
check_email 'Explicit offline mode ignores the configured public key' \
    '.summary.quscore | .dkim == ["unchecked"] and .score == 361 and .signature_points == null' \
    "$fixture/delivery.eml" --offline
sed 's/One local delivery/Altered delivery/' "$fixture/delivery.eml" > "$profile/changed.eml"
check_email '#1641 changed message fails DKIM independently of key policy' \
    'any(.findings[]; .dkim.verdict == "fail" and .severity == "medium")' "$profile/changed.eml"
check_email '#1619 the piped message wins over a configured profile' \
    '.summary.quscore.scope == "message"' qureddy.test < "$fixture/delivery.eml"
check_email 'Two signed ARC sets pass without minting a DKIM pass' \
    'any(.evidence[]; .email.arc.sets == 2 and .email.arc.verification == "pass")
     and .summary.quscore.dkim == ["unsigned"]' "$fixture/arc.eml"

jq '{deliveries:[.local, (.local | .run_id = ("b"*32) | .transport.group = "X25519")]}' \
    "$fixture/delivery.json" > "$profile/routes.json"
check_email 'Each delivery retains its own grade' \
    '([.summary.delivery_scores[].score] | sort) == [640,725]' "$profile/routes.json"
printf '\nSaved delivery with HTTPS TLS reporting\n'
scan_email qureddy.test --format rich4 </dev/null

printf '\nSaved DNS and Microsoft examples\n'
export QUREDDY_EMAIL_DIR="$fixture/profiles"
check_email 'MX, TLSA and MTA-STS policy alone leave transport ungraded' \
    '.summary.quscore.scope == "policy" and .summary.quscore.score == 799
     and any(.evidence[]; .dns.rrtype == "MX")
     and any(.evidence[]; .dns.rrtype == "TLSA")
     and any(.evidence[]; .evidence_type == "email.mta_sts.policy")' qureddy.test </dev/null

check_receiver() {
    check_email "#1605 $1 reports DKIM pass, DMARC fail and composite pass independently" \
        ".evidence[0].email.source == \"$1\" and .summary.quscore.score == 400"' and
        any(.evidence[].email.policy; .receiver_dkim == "pass" and .receiver_dmarc == "fail"
            and .receiver_compauth == "pass" and .receiver_compauth_reason == "103")' "$2" </dev/null
}

check_receiver microsoft365 sender.test
jq '.exchange.kind = "exchange-online"' "$fixture/profiles/sender.test.json" > "$profile/online.json"
check_receiver exchange-online "$profile/online.json"
check_email '#1605 Exchange Server advertises STARTTLS, negotiated TLS remains unknown' \
    '.summary.quscore.scope == "transport" and .summary.quscore.score == null
     and any(.evidence[].email.transport; .direction == "receive" and .receiver_port == 25
        and .starttls_advertised and .outcome == "unknown" and .tls == null and .cipher == null)' \
    exchange.test </dev/null
