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
    "$cli" scan email "$1" --inbox "$box" --format ocsf </dev/null | jq -ser --arg subject "email://$1" '
        def linked:
            .finding_info.uid as $id |
            [.enrichments[] | select(.data.evidence_ids)] as $links |
            ($links | length) == 1 and $links[0].name == "finding_info.uid" and
            $links[0].value == $id and
            ($links[0].data.evidence_ids | type == "array" and length > 0 and
                all(.[]; startswith("qr-ev-")));
        def measured:
            .quscore_direction == "higher_is_better" and
            .quscore_min == 300 and .quscore_max == 850 and
            (.quscore | type) == "number" and .quscore >= .quscore_min and .quscore <= .quscore_max and
            (if .quscore_status == "provisional" then (has("quscore_rating") | not)
             else (.quscore_status | IN("limited", "adverse")) and
                  (.quscore_rating | IN("A+", "A", "B", "C", "D", "F")) end);
        def assessed:
            [.enrichments[] | select(.type == "qureddy_assessment")] as $grades |
            (.finding_info.types[0] | split(".")[1] |
                IN("dane", "spf", "tls_rpt", "bimi", "dmarc", "mta_sts")) as $policy |
            .resources[0].uid == $subject and
            (if .finding_info.types[0] == "dns.dnssec.bogus" then ($grades | length) == 0
             else ($grades | length) == 1 and
            $grades[0].name == "resources[0].uid" and $grades[0].value == $subject and
            ($grades[0].data | measured and
                (if $policy then .quscore_scope == "policy" and .quscore_method == "email-policy-v3"
                 else .quscore_scope == "message" and .quscore_method == "email-v2" end)) end);
        def mail_event:
            .category_uid == 2 and .activity_id == 1 and
            .type_uid == (.class_uid * 100 + .activity_id) and
            (.resources[0].type == "Domain") and
            any(.observables[]; .type_id == 1 and .type == "Hostname" and ("email://" + .value) == $subject) and
            (if .class_uid == 2004 then (has("vulnerabilities") | not)
             else .class_uid == 2002 and (.vulnerabilities[0].cwe.uid | type) == "string" end);
        def no_risk_mapping:
            all(.. | objects; (has("risk_score") or has("risk_rating") or (.type | IN("risk_score", "risk_rating"))) | not);
        if length > 0 and ([.[].finding_info.uid] | unique | length) == length
           and all(.[]; .metadata.version == "1.6.0" and mail_event and linked and assessed and no_risk_mapping)
        then "OCSF findings linked    \(length)"
        else error("OCSF event identity, evidence links or QuScore metadata are inconsistent") end'
}

check_dns_rows() {
    jq -er --arg format "$1" '
        def cbom_dns:
            [.annotations[].text | split("\n")[] | select(startswith("Evidence IDs: ")) |
                ltrimstr("Evidence IDs: ") | split(", ")[]] as $refs |
            [.metadata.properties[] |
                select((.name | startswith("qureddy:email.evidence/")) and (.name | endswith(".dns"))) |
                (.name | ltrimstr("qureddy:email.") | rtrimstr(".dns")) as $alias |
                (.value | fromjson) |
                if (.name | contains("._domainkey.")) and ($refs | index($alias) == null)
                then error("Unlinked CBOM signing lookup") else . end];
        def valid:
            (.source | startswith("loopback-")) and .status != "error" and
            (.dnssec | IN("secure", "insecure", "bogus", "indeterminate")) and
            (has("values") | not) and
            (if .status == "answer" then ((.rrset_sha256 // "") | test("^[0-9a-f]{64}$"))
             else (has("rrset_sha256") | not) end);
        if $format == "cbom" then cbom_dns
        elif .scan.status == "completed" and .scan.total_attempts == (.evidence | length)
           and .scan.scanner_name == "dns" and (.scan.scan_id | startswith("qr-scan-dns-"))
        then [.evidence[].dns] else error("Incomplete local DNS scan") end |
        if (all(.[]; valid) and any(.[]; .rrtype == "MX") | not)
        then error("Missing or invalid redacted DNS observations")
        elif $format == "cbom" then "CBOM DNS observations   \(length)"
        else .[] | [.name, .rrtype, .status, .dnssec] | @tsv end'
}

# Use the same checks for the standalone policy and the inbox's secondary assessment.
check_sts() {
    jq -ce '
        if (
            [.findings[] | select(.rule_id == "email.mta_sts")] as $sts |
            [.evidence[] | select(.evidence_type == "email.mta_sts.policy")] as $policy |
            [.coverage[] | select(.collector == "MTA-STS" and .scope == "MTA-STS policy retrieval") | .state] as $state |
            if ($sts | length) != 1 then false
            elif ($policy | length) == 0 then
                $state == ["not_run"] and ($sts[0].finding_type | IN("email.mta_sts.fetch_failed", "email.mta_sts.observed") | not)
            else
                ($policy | length) == 1 and ($sts[0].evidence_ids | index($policy[0].id)) != null and
                (if $policy[0].email.result == "validated" then $state == ["complete"]
                 else $state == ["failed"] and $sts[0].finding_type == "email.mta_sts.fetch_failed" end)
            end
        ) then . else error("MTA-STS retrieval coverage or evidence differs from the finding") end'
}

check_publication() {
    check_sts | jq -ce '
        def states($collector; $scope):
            [.coverage[] | select(.collector == $collector and .scope == $scope) | .state];
        def publication_state:
            if IN("email.dane.observed", "email.dane.missing") then "complete"
            elif . == "email.dane.not_applicable" then "not_run"
            else "partial" end;
        (.summary.policy_score // .summary.quscore) as $q |
        ($q.policy_gaps // []) as $gaps |
        [.findings[] | select(.rule_id == "email.dane")] as $dane |
        .target.host as $host |
        [.evidence[] | select(.dns.rrtype == "MX" and .dns.name == $host) | .id] as $mx |
        any(.evidence[].dns; .source == "loopback-pinned-dnskey") as $pinned |
        if .scan.scanner_name != "email" or (.scan.scan_id | startswith("qr-scan-email-") | not)
        then error("Email scan identity differs from the report subject")
        elif (.summary.interpretation.headline | endswith("No combined domain grade.") | not)
           or ($dane[0].finding_type != "email.dane.not_applicable" and
               ((.summary.interpretation.headline | contains("SMTP transport · Not assessed") | not)
                or (.summary.interpretation.display.evaluation.observed_facts |
                    map(select(startswith("SMTP transport ·"))) != ["SMTP transport · Not assessed"])))
        then error("The report must separate DNS publication and unmeasured SMTP transport")
        elif states("DNSSEC"; "Local chain validation") != ["not_run"]
           or ((states("DNSSEC"; "Pinned RRset signatures") | length) != (if $pinned then 1 else 0 end))
        then error("DNSSEC chain and direct signature coverage disagree with the resolver")
        elif ($mx | length) != 1 or ($dane | length) != 1
           or ($dane[0].evidence_ids | index($mx[0])) == null
           or states("DANE"; "SMTP DANE publication") != [($dane[0].finding_type | publication_state)]
        then error("DANE coverage or recipient MX reference differs from the finding")
        elif $q.scope != "policy" or ($q.score | type) != "number" or ($q | has("rating") | not)
           or (($dane[0].finding_type == "email.dane.unassessed") != ($gaps | any(. == "email.dane.unassessed")))
           or (if $q.status == "provisional" then $q.rating != null or ($gaps | length) == 0
               else ($q.rating | type) != "string" end)
        then error("Inconsistent policy subtotal, rating or DANE gap")
        elif .summary.quscore.scope == "policy" and $gaps == ["email.dane.unassessed"]
           and (.summary.interpretation.reason_codes | index($gaps[0]) == null)
        then error("A DNS publication gap cannot be resolved by a saved SMTP session")
        else . end'
}

check_domain() {
    local domain=$1 policy
    if [[ ! $domain =~ ^[a-z0-9][a-z0-9.-]*\.test$ || -e $domain || -L $domain ]]; then
        echo "Expected a .test domain without a matching file" >&2
        return 1
    fi
    jq -e --arg domain "$domain" 'has($domain)' "$settings" >/dev/null
    "$cli" scan dns "$domain" --format json </dev/null | check_dns_rows json
    policy=$("$cli" scan email "$domain" --format json </dev/null | check_publication |
        jq -ce '.summary.quscore | {scope, score, rating, status, policy_gaps}')
    jq -er '"Policy QuScore    \(.score) (\(.rating // .status))",
        (.policy_gaps[]? | "Unresolved        \(.)")' <<<"$policy"
    check_inbox "$domain" "$policy"
    check_event_links "$domain"
    "$cli" scan email "$domain" --inbox "$box" --format cbom </dev/null | check_dns_rows cbom
}

check_inbox() {
    "$cli" scan email "$1" --inbox "$box" --format json </dev/null |
        check_publication | jq -er --argjson policy "$2" '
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
           or (($q.policy_gaps // []) | length) > 0
           or (.summary.policy_score | {scope, score, rating, status, policy_gaps}) != $policy
           or (any(.coverage[]; .collector == "Inbox" and .scope == "Collected message") | not)
           or (any(.evidence[].dns; .rrtype == "MX") | not)
           or any(.evidence[].dns | select(.); .source | startswith("loopback-") | not)
        then error("Expected a live message and local DNS observations")
        else "Signing TXT linked    \($keys | length)",
             "Message QuScore   \($q.score) (\($q.rating))   DKIM=\($q.dkim | join(","))   SMTP=\($q.transport)",
             (.coverage[] | select(.collector | IN("DNSSEC", "DANE", "MTA-STS")) |
                "\(.scope)    \(.state)"),
             (.findings[] | .finding_type | select(startswith("email.arc.") or startswith("email.dane."))) end'
}

for domain in "${@:-qureddy.test}"; do
    check_domain "$domain"
done
