#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Compare the DNS and mail policy paths for one domain with published MX records.
set -euo pipefail
umask 077
unset QUREDDY_EMAIL_DIR QUREDDY_EMAIL_INBOX
domain=${1:?Supply a mail domain with an explicit MX and at most eight delivery hosts}
cli=${QUREDDY_BIN:-qureddy}
[[ ! -e $domain && ! -L $domain ]] || { echo 'Expected a domain, found a file.' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

expected_source=system-resolver
if [[ -f ${XDG_CONFIG_HOME:-$HOME/.config}/qureddy/dns-validator.json ]]; then
    expected_source=loopback-validating-resolver
fi

for kind in dns email; do
    "$cli" scan "$kind" "$domain" --format json </dev/null > "$work/$kind.json"
    "$cli" scan "$kind" "https://$domain/" --format json </dev/null > "$work/$kind-url.json"
    jq -es '
        def result: [.target.host, .target.locator, .summary.quscore.scope, .summary.quscore.score,
            ([.evidence[].dns | select(.) | [.name,.rrtype,.status,.source,.dnssec]] | sort)];
        (.[0]|result)==(.[1]|result)
    ' "$work/$kind.json" "$work/$kind-url.json" >/dev/null
    jq -ec --arg kind "$kind" --arg source "$expected_source" '
        [.evidence[] | .dns | select(.)] as $dns |
        [$dns[] | select(.rrtype=="MX" and .status=="answer")] as $mx |
        [$dns[] | select(.rrtype=="TLSA")] as $routes |
        if ($mx|length)!=1 or ($routes|length)<1 or ($routes|length)>8
            or any($dns[]; .source!=$source or .status=="error" or has("values"))
            or ($source=="system-resolver" and any($dns[]; .dnssec!="indeterminate"))
            or .scan.total_attempts < ($dns|length)
        then error("Missing MX, failed DNS response, wrong resolver or invalid question count")
        else {command:$kind, source:$source, questions:($dns|length), routes:($routes|length),
              score:.summary.quscore.score, status:.summary.quscore.status} end
    ' "$work/$kind.json"
done

jq -es '
    def questions: [.evidence[] | .dns | select(.rrtype=="MX" or .rrtype=="TLSA")
                    | [.rrtype,.name,.status,.dnssec]] | sort;
    def links: [.evidence[] | select(.dns.rrtype=="MX" or .dns.rrtype=="TLSA") | .id] | sort;
    .[0] as $dns | .[1] as $mail |
    ($dns|questions)==($mail|questions) and
    ($mail|links)==([$mail.findings[] | select(.rule_id=="email.dane") | .evidence_ids[]]|sort)
    and $mail.summary.quscore.scope=="policy" and ($mail.summary.quscore.score|type)=="number"
' "$work/dns.json" "$work/email.json" >/dev/null
echo "PASS  Domain and URL agree on mail routes, DANE evidence links and policy score"
