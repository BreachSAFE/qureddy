#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Ephemeral MailHog STARTTLS certificate → signed hosted MX/TLSA → delegated DoT verdict.
# Unbound refuses the root. Only the private example. zone has an authoritative server.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/check-live-mail-trust.sh"

recipient=sender.example
exchange=mx.provider.example

publish_hosted_mail() {
    local address
    address=$(docker inspect "$mail_front" --format '{{.NetworkSettings.Networks.bridge.IPAddress}}')
    [[ $spki =~ ^[0-9a-f]{64}$ && $cert =~ ^[0-9a-f]{128}$ ]]
    cat > "$lab/signer/mail.zone" <<EOF
\$ORIGIN example.
\$TTL 60
@ IN SOA ns hostmaster 1 7200 3600 1209600 60
@ IN NS ns
ns IN A 127.0.0.1
$recipient. IN TXT "v=spf1 -all"
_dmarc.$recipient. IN CNAME policy.$exchange.
policy.$exchange. IN TXT "v=DMARC1; p=reject"
$recipient. IN MX 10 $exchange.
$recipient. IN CAA 0 issue "authority.example; accounturi=https://authority.example/private-caa"
$recipient. IN CAA 0 issuewild ";"
$recipient. IN CAA 0 iodef "mailto:private-caa@$recipient"
$recipient. IN CAA 0 iodef "https://$recipient/private-caa"
$exchange. IN A $address
_25._tcp.$exchange. 30 IN CNAME keys._dane.example.
keys._dane.example. IN TLSA 3 1 1 $spki
keys._dane.example. IN TLSA 3 0 2 $cert
missing.example. IN TXT "v=spf1 -all"
_25._tcp.missing.example. IN CNAME no-key.example.
no-key.example. IN TXT "No TLSA at the terminal name"
EOF
    cat > "$lab/signer/Corefile" <<EOF
example.:10553 {
    dnssec example. {
        key file /signer/zone
    }
    file /signer/mail.zone example.
}
EOF
    launch_signer
}

prepare_services() {
    # The shared proxy helper uses zone as the SMTP certificate identity.
    local zone=$exchange
    [[ ! -e $recipient && ! -L $recipient ]]
    make_dns_keys example
    make_tls_keys
    launch_front
    read_associations
    publish_hosted_mail
    start_validator signer/zone.key example
    export XDG_CONFIG_HOME="$lab" SSL_CERT_FILE="$lab/ca.pem"
}

run_scan() {
    local kind=$1 name=$2 expected=$3 rc=0
    jq -n --argjson port "$tls_port" --arg name "$name" \
        '{port:$port,validator_name:$name}' > "$lab/qureddy/dns-validator.json"
    "$cli" scan "$kind" "$recipient" --format json </dev/null > "$lab/report" || rc=$?
    printf '%s %s exit %s\n' "$kind" "$name" "$rc"
    jq -ec '
        [.evidence[].dns | select(.)] as $rows |
        {questions:($rows | length), sources:($rows | map(.source) | unique),
         verdicts:($rows | map(.dnssec) | unique),
         dane:[.findings[] | select(.rule_id=="email.dane") | .finding_type]}' "$lab/report"
    [[ $rc == "$expected" ]]
    jq -e '
        [.evidence[].dns | select(.)] as $rows |
        ($rows | length)>0 and all($rows[]; .source=="loopback-validating-resolver") and
        any(.coverage[]; .scope=="Local chain validation" and .state=="not_run")' \
        "$lab/report" >/dev/null
}

check_trusted() {
    run_scan "$1" resolver.qureddy.test 0
    jq -er -L "$(dirname "${BASH_SOURCE[0]}")" --arg host "$recipient" --arg mxhost "$exchange" --arg spki "$spki" --arg cert "$cert" '
        include "mail_dns";
        mail_dns as $counts |
        [.evidence[] | select(.dns)] as $rows |
        [$rows[] | select(.dns.rrtype=="MX")] as $mx |
        [$rows[] | select(.dns.rrtype=="TLSA")] as $tlsa |
        ($tlsa[0].dns.tlsa // [] | sort_by(.selector)) as $claims |
        if $counts.domain_verdicts==["secure"] and $counts.tlsa_verdicts==["secure"] and
            $counts.tlsa_questions==1 and $counts.tlsa_answers==1 and $counts.associations==2 and
            all($rows[]; .dns.dnssec=="secure") and
            any(.coverage[]; .scope=="Validating resolver" and .state=="complete") and
            ($mx | length)==1 and $mx[0].dns.name==$host and $mx[0].dns.status=="answer" and
            ($tlsa | length)==1 and $tlsa[0].dns.name==("_25._tcp."+$mxhost) and
            ($tlsa[0].dns.ttl | type=="number" and .<=30) and
            $claims==[{usage:3,selector:0,matching_type:2,association_digest:$cert},
                      {usage:3,selector:1,matching_type:1,association_digest:$spki}]
        then "PASS · TLSA alias retains the MX owner, shortest TTL and both live certificate digests"
        else error("Missing authenticated hosted MX or certificate association") end' \
        "$lab/report"
}

check_caa() {
    jq -er --arg host "$recipient" '
        [.evidence[].dns | select(.rrtype=="CAA")] as $rows |
        if ($rows | length)==1 and $rows[0].name==$host and
           $rows[0].dnssec=="secure" and $rows[0].status=="answer" and
           $rows[0].caa=={issue:["authority.example"],issuewild:[],iodef_schemes:["https","mailto"]} and
           (tostring | contains("private-caa") | not) and
           all(.findings[]; (.rule_id | startswith("dns.caa.") | not))
        then "PASS · signed CAA specifies issuer and denies wildcard issuance. Private fields redacted."
        else error("CAA projection, redaction or finding mismatch") end' "$lab/report"
}

check_grade() {
    jq -er '
        [.evidence[].id] as $ids |
        .summary.quscore as $score |
        if $score.method=="dns-policy-v1" and $score.scope=="dns" and
           $score.units==525 and $score.budget==600 and $score.score==781 and
           $score.gaps==[] and $score.status=="assessed" and
           all($score.factors[]; .source as $id | $ids | index($id)!=null) and
           ([$score.factors[] | {key:.category,value:.points}] | from_entries)==
             {spf:100,dmarc:150,mta_sts:0,tls_rpt:0,dane:125,caa:50,dnssec:100}
        then "PASS · seven DNS controls, two authenticated negatives, 525 units yield 781"
        else error("DNS grade or attribution differs from the signed records") end' "$lab/report"
}

check_email() {
    jq -er '
        [.evidence[] | select(.dns.rrtype=="MX" or .dns.rrtype=="TLSA") | .id] as $ids |
        [.findings[] | select(.rule_id=="email.dane")] as $findings |
        .summary.quscore as $score |
        if all(.evidence[].dns; .rrtype!="CAA") and
            ($findings | length)==1 and $findings[0].finding_type=="email.dane.observed" and
            ($findings[0].evidence_ids | sort)==($ids | sort) and
            any(.evidence[].dns; .name=="_dmarc.sender.example" and
                .status=="answer" and .rrtype=="TXT" and .dnssec=="secure") and
            any(.findings[]; .rule_id=="email.dmarc" and .dmarc_request=="reject") and
            any(.evidence[].dns; .name=="_mta-sts.sender.example" and
                (.status | IN("nodata","nxdomain")) and .dnssec=="secure") and
            $score.scope=="policy" and $score.transport=="unreported" and
            [$score.factors[] | select(.factor | startswith("DANE")) | .points]==[125]
        then "PASS · signed TXT alias, authenticated denial and 125 DANE publication points, SMTP unreported"
        else error("Incorrect DANE attribution, denial or score") end' "$lab/report"
}

check_alias_denial() {
    local recipient=missing.example
    run_scan "$1" resolver.qureddy.test 0
    jq -er '
        [.evidence[].dns | select(.rrtype=="TLSA")] as $routes |
        if ($routes | length)==1 and $routes[0].name=="_25._tcp.missing.example" and
           $routes[0].dnssec=="secure" and $routes[0].status=="nodata" and
           ($routes[0] | has("rrset_sha256") or has("tlsa") | not)
        then "PASS · signed CNAME without terminal TLSA is NODATA for the selected route"
        else error("Incorrect denial or TLSA attribution") end' "$lab/report"
}

check_rejected() {
    run_scan "$1" mismatch.qureddy.test 2
    jq -er -L "$(dirname "${BASH_SOURCE[0]}")" '
        include "mail_dns";
        mail_dns as $counts |
        if $counts.domain_errors>0 and $counts.mx_answers==0 and $counts.tlsa_answers==0 and
            any(.coverage[]; .scope=="Validating resolver" and .state=="failed") and
            all(.evidence[].dns | select(.); .status=="error" and .dnssec=="indeterminate"
                and (has("ede_codes") | not)) and .summary.quscore.score==null
        then "PASS · wrong TLS name rejected without fallback"
        else error("Resolver identity failure changed provider or created a verdict") end' \
        "$lab/report"
}

check_tlsa_components() {
    # Verify both TLSA methods and the native link to the observation that declared them.
    jq -er '
        [.components[]? | select(.cryptoProperties.algorithmProperties.primitive=="hash")] as $hashes |
        if ($hashes | map(.name) | sort)==["SHA-256","SHA-512"] and
           all($hashes[]; .type=="cryptographic-asset" and
               .cryptoProperties.algorithmProperties.cryptoFunctions==["digest"] and
               any(.evidence.occurrences[]?; .additionalContext | contains("evidence_type=dns.tlsa")))
        then "PASS · both TLSA hash algorithms link to the DNS observation"
        else error("Missing or misattributed TLSA hash components") end' "$1"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    prepare_services
    check_trusted dns
    check_caa
    check_grade
    check_trusted email
    check_email
    for kind in dns email; do
        "$cli" scan "$kind" "$recipient" --format cbom </dev/null > "$lab/$kind.cdx.json"
        check_tlsa_components "$lab/$kind.cdx.json"
        check_alias_denial "$kind"
    done
    check_rejected dns
    check_rejected email
fi
