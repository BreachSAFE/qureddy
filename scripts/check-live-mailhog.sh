#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Read-only end-to-end checks of the local MailHog and loopback DNS services.
set -euo pipefail

unset QUREDDY_EMAIL_INBOX QUREDDY_EMAIL_DIR
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
box=http://127.0.0.1:8025
settings=${XDG_CONFIG_HOME:-"$HOME/.config"}/qureddy/test-dns.json
cli=${QUREDDY_BIN:-qureddy}

check_event_links() {
    "$cli" scan email "$1" --inbox "$box" --format ocsf </dev/null | jq -ser '
        def linked:
            .finding_info.uid as $id |
            [.enrichments[] | select(.data.evidence_ids)] as $links |
            ($links | length) == 1 and $links[0].name == "finding_info.uid" and
            $links[0].value == $id and
            ($links[0].data.evidence_ids | type == "array" and length > 0 and
                all(.[]; startswith("qr-ev-")));
        def correct_scope:
            .finding_info.types[0] as $rule |
            [.enrichments[].data.quscore_scope | select(.)] as $scopes |
            if $rule == "email.dkim.signature" or $rule == "email.arc" then $scopes == ["message"]
            elif $rule == "email.spf" then $scopes == ["policy"]
            else true end;
        if length > 0 and all(.[]; linked and correct_scope)
        then "OCSF findings linked    \(length)"
        else error("Missing evidence IDs or incorrect score scope on an OCSF finding") end'
}

check_domain() {
    local domain=$1
    if [[ ! $domain =~ ^[a-z0-9][a-z0-9.-]*\.test$ || -e $domain || -L $domain ]]; then
        echo "Expected a .test domain without a matching file" >&2
        return 1
    fi
    jq -e --arg domain "$domain" 'has($domain)' "$settings" >/dev/null
    "$cli" scan dns "$domain" --format json </dev/null | jq -er '
        [.evidence[].dns] as $rows |
        if .scan.status != "completed" or .scan.total_attempts != ($rows | length)
           or any($rows[]; (.source | startswith("loopback-") | not) or .status == "error")
           or any($rows[]; has("values") or
                (if .status == "answer" then ((.rrset_sha256 // "") | test("^[0-9a-f]{64}$") | not)
                 else has("rrset_sha256") end))
           or (any($rows[]; .rrtype == "MX") | not)
        then error("Expected live local DNS observations")
        else $rows[] | [.name, .rrtype, .status, .dnssec] | @tsv end'
    "$cli" scan email "$domain" --format json </dev/null | jq -er '
        .summary.quscore as $q |
        if $q.scope != "policy" or ($q.score | type) != "number"
           or (any(.evidence[].dns; .rrtype == "MX") | not)
        then error("Missing policy assessment or MX response")
        else "Policy QuScore    \($q.score) (\($q.rating))" end'
    check_inbox "$domain"
    check_event_links "$domain"
}

check_inbox() {
    "$cli" scan email "$1" --inbox "$box" --format json </dev/null | jq -er '
        def signing_owners:
            if .selector then [(.selector + "._domainkey." + .domain | ascii_downcase)]
            else (.arc.owners // []) end;
        .summary.quscore as $q |
        INDEX(.evidence[]; .id) as $by_id |
        INDEX(.evidence[] | select(.dns.rrtype == "TXT" and (.dns.name | contains("._domainkey.")));
            .dns.name) as $keys |
        [.findings[] | select(.rule_id == "email.dkim.signature" or .rule_id == "email.arc")] as $signing |
        [$signing[].evidence_ids[1:][]] as $linked |
        if any($signing[];
            .evidence_ids as $ids |
            ([$by_id[$ids[0]].email | signing_owners[] | $keys[.].id // empty] != $ids[1:]))
            or ([$keys[].id] - $linked | length) > 0
        then error("Signing result does not reference the matching DNS key lookup")
        else . end |
        if $q.scope != "message" or ($q.score | type) != "number"
           or .summary.policy_score.scope != "policy"
           or (any(.coverage[]; .collector == "Inbox" and .scope == "Collected message") | not)
           or (any(.evidence[].dns; .rrtype == "MX") | not)
           or any(.evidence[].dns | select(.); .source | startswith("loopback-") | not)
        then error("Expected a live message and local DNS observations")
        else "Signing TXT linked    \($keys | length)",
             "Message QuScore   \($q.score) (\($q.rating))   DKIM=\($q.dkim | join(","))   SMTP=\($q.transport)",
             (.findings[] | .finding_type | select(startswith("email.arc.") or startswith("email.dane."))) end'
}

for domain in "${@:-qureddy.test}"; do
    check_domain "$domain"
done
