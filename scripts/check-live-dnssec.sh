#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Read-only DNS and email checks against an operator-configured loopback mail zone.
set -euo pipefail
umask 077
unset QUREDDY_EMAIL_DIR QUREDDY_EMAIL_INBOX
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
zone=${1:-qureddy.test}
cli=${QUREDDY_BIN:-qureddy}
dns=${XDG_CONFIG_HOME:-"$HOME/.config"}/qureddy/test-dns.json
if [[ ! $zone =~ ^[a-z0-9][a-z0-9.-]*\.test$ || -e $zone || -L $zone ]]; then
    echo "Expected a .test zone without a matching file" >&2
    exit 1
fi
jq -e --arg zone "$zone" 'has($zone)' "$dns" >/dev/null
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

check_report() {
    jq -er --arg area "$1" --arg mode "$2" '
        [.evidence[] | select(.dns)] as $rows |
        [.coverage[] | select(.scope == "Validating resolver") | .state] as $state |
        [$rows[] | select(.dns.dnssec == "bogus" or
            (.dns.status == "error" and ((.dns.ede_codes // []) | index(6) != null))) | .id] as $bad |
        [.findings[] | select(.rule_id == "dns.dnssec.bogus")] as $alerts |
        if ($rows | length) == 0 or any($rows[]; .dns.source | startswith("loopback-") | not)
            or (any(.coverage[]; .scope == "Local chain validation" and .state == "not_run") | not)
        then error("Expected loopback observations with separate local validation coverage")
        elif (.findings | length) != .summary.finding_count
            or ($bad | sort) != ([$alerts[].evidence_ids[]] | sort)
            or any($alerts[]; .protocol != "dns" or .severity != "critical" or (.evidence_ids | length) != 1)
            or ($alerts | length) != ([$alerts[].finding_hash] | unique | length)
            or (($alerts | length) > 0 and .summary.highest_severity != "critical")
        then error("DNSSEC failure evidence or summary mismatch")
        elif $mode == "tls_required" and ($state != ["failed"] or ($alerts | length) != 0 or
            any($rows[].dns; .source != "loopback-validating-resolver" or
                .dnssec != "indeterminate" or .status != "error"))
        then error("TLS failure must leave every question unavailable without fallback")
        elif $mode == "configured" and (any($rows[].dns; .status != "error") | not)
        then error("Local DNS service did not answer")
        elif any($rows[].dns; .source == "loopback-resolver" and .dnssec != "indeterminate")
        then error("Plain DNS cannot establish a trust verdict")
        else {area:$area, mode:$mode, questions:($rows | length), validator:$state,
              verdicts:($rows | map(.dns.dnssec) | unique), critical_dns:($alerts | length)} end' "$scratch/report"
}

check_pair() {
    local area rc
    for area in dns email; do
        rc=0
        "$cli" scan "$area" "$zone" --format json </dev/null > "$scratch/report" || rc=$?
        echo "$area ($1) exit $rc"
        [[ $rc == "$2" ]]
        check_report "$area" "$1"
    done
}

check_pair configured 0
# Only require TLS on the known plaintext lab port. Use a process-private configuration.
if [[ $zone == qureddy.test ]] && jq -e '.["qureddy.test"] == 15553' "$dns" >/dev/null; then
    mkdir -p "$scratch/qureddy"
    jq '{"qureddy.test": {port:.["qureddy.test"],validator_name:"resolver.qureddy.test"}}' \
        "$dns" > "$scratch/qureddy/test-dns.json"
    export XDG_CONFIG_HOME="$scratch"
    check_pair tls_required 2
else
    echo "Skipped TLS mismatch check. It requires the plaintext qureddy.test service on 15553."
fi
