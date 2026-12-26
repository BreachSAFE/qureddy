#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Validate live mail DNS with temporary online signing and an independent TLS validator.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/mail-trust-lib.sh"

scan() {
    local kind=$1 mode=$2 expected=$3 rc=0
    shift 3
    "$cli" scan "$kind" "$zone" "$@" --format json </dev/null > "$lab/result" || rc=$?
    printf '%s %s exit %s\n' "$kind" "$mode" "$rc"
    [[ $rc == "$expected" ]]
    jq -ec '
        [.evidence[] | .dns | select(.)] as $rows |
        {questions:($rows|length), answers:([$rows[] | select(.status=="answer")]|length),
         verdicts:($rows|map(.dnssec)|unique), ede:([$rows[].ede_codes[]?]|unique),
         critical_dns:([.findings[] | select(.protocol=="dns" and .severity=="critical")]|length),
         policy:(.summary.policy_score // .summary.quscore | .score),
         rating:(.summary.policy_score // .summary.quscore | .rating),
         dane:[.findings[] | select(.rule_id=="email.dane")|.finding_type]}' "$lab/result"
    jq -e '
        any(.evidence[]; .dns!=null) and
        any(.coverage[]; .scope=="Local chain validation" and .state=="not_run") and
        all(.evidence[].dns|select(.); (.source|startswith("loopback-")) and
            ((.status=="answer") == has("rrset_sha256")))' "$lab/result" >/dev/null
}

apex_digest() {
    jq -er '[.evidence[].dns | select(.name=="qureddy.test" and .rrtype=="TXT")
             | .rrset_sha256] | if length==1 then .[0] else error("Missing apex TXT") end' "$lab/result"
}

check_caa() {
    jq -e --arg zone "$zone" '
        [.evidence[] | select(.dns.rrtype=="CAA")] as $rows |
        [.findings[] | select(.rule_id=="dns.caa.nodata")] as $notices |
        ($rows | length)==1 and $rows[0].dns.name==$zone and
        ($rows[0].dns.status | IN("answer", "nodata")) and
        (if $rows[0].dns.status=="nodata"
         then ($notices | length)==1 and $notices[0].severity=="info" and
            $notices[0].evidence_ids==[$rows[0].id] and ($rows[0].dns | has("caa") | not)
         else ($notices | length)==0 and ($rows[0].dns | has("caa")) end)' "$lab/result" >/dev/null
}

check_alerts() {
    jq -e --arg kind "$1" '
        [.evidence[] | select(.dns.dnssec=="bogus" or (.dns.ede_codes // [] | index(6)!=null)) | .id] as $bad |
        [.findings[] | select(.rule_id=="dns.dnssec.bogus")] as $alerts |
        ($bad|length)>0 and ($bad|sort)==([$alerts[].evidence_ids[]]|sort) and
        (.summary.highest_severity=="critical") and
        ($alerts|length)==([$alerts[].finding_hash]|unique|length) and
        all($alerts[]; .severity=="critical" and .finding_type==("dns.dnssec.bogus."+$kind)
            and (.evidence_ids|length)==1)' "$lab/result" >/dev/null
}

check_direct() {
    use_pin signer/mail.key
    scan dns pinned 0
    check_caa
    [[ $(apex_digest) == "$baseline" ]]
    jq -e 'any(.coverage[]; .scope=="Pinned RRset signatures" and .state=="complete") and
        all(.evidence[].dns; .source=="loopback-pinned-dnskey" and
            .dnssec==(if .status=="answer" then "secure" else "indeterminate" end)) and
        all(.findings[]; .rule_id=="dns.caa.nodata")' "$lab/result" >/dev/null
    use_pin wrong.key
    scan dns wrong-pin 0
    [[ $(apex_digest) == "$baseline" ]]
    check_alerts pinned
}

check_delegated() {
    scan "$1" trusted 0 "${@:2}"
    if [[ $1 == dns ]]; then check_caa; fi
    [[ $(apex_digest) == "$baseline" ]]
    jq -e -L "$(dirname "${BASH_SOURCE[0]}")" '
        include "mail_dns";
        mail_dns as $counts |
        $counts.tlsa_questions>0 and $counts.tlsa_answers==0 and $counts.associations==0 and
        $counts.tlsa_negative==$counts.tlsa_questions and $counts.tlsa_verdicts==["secure"] and
        any(.coverage[]; .scope=="Validating resolver" and .state=="complete") and
        all(.evidence[].dns|select(.); .source=="loopback-validating-resolver" and .dnssec=="secure") and
        any(.evidence[].dns; .rrtype=="TLSA" and (.status|IN("nodata","nxdomain"))) and
        all(.findings[]; .protocol!="dns" or .rule_id=="dns.caa.nodata") and
        (if .scan.scanner_name=="email" then
            any(.findings[]; .finding_type=="email.dane.missing") and
            any(.coverage[]; .collector=="DANE" and .state=="complete") and
            (.summary.policy_score // .summary.quscore | .rating!=null)
         else true end)' "$lab/result" >/dev/null
    if [[ $# -gt 1 ]]; then
        jq -e '.summary.quscore.scope=="message" and .summary.policy_score.scope=="policy" and
            .summary.quscore.transport=="unreported" and
            any(.coverage[]; .collector=="Inbox" and .state=="complete")' "$lab/result" >/dev/null
    fi
}

check_rejection() {
    scan "$1" "$2" 2
    jq -e 'any(.coverage[]; .scope=="Validating resolver" and .state=="failed") and
        all(.evidence[].dns|select(.); .status=="error" and .dnssec=="indeterminate" and
            .source=="loopback-validating-resolver") and .summary.quscore.score==null' "$lab/result" >/dev/null
    if [[ $2 == wrong-name ]]; then
        jq -e '(.findings | length)==0 and all(.evidence[].dns; has("ede_codes")|not)' "$lab/result" >/dev/null
    else
        check_alerts resolver_ede
        jq -e 'all(.evidence[].dns|select(.); .ede_codes==[6]) and
            all(.findings[]; .rule_id!="email.dane" or .finding_type=="email.dane.unassessed")' "$lab/result" >/dev/null
    fi
}

# A failed key lookup can coexist with a scored message. The DNS event owns no message grade.
check_events() {
    "$cli" scan email "$zone" --inbox http://127.0.0.1:8025 --format ocsf </dev/null |
        jq -ser '
            [.[] | select(.finding_info.types[0]=="dns.dnssec.bogus")] as $dns |
            if ($dns|length)>0 and
                all($dns[]; all(.enrichments[]; .type!="qureddy_assessment") and
                    any(.enrichments[]; (.data.evidence_ids|length)==1)) and
                any(.[].enrichments[]; .type=="qureddy_assessment" and .data.quscore_scope=="message")
            then "OCSF DNS alerts with one link and no email grade: \($dns|length)"
            else error("Incorrect scope or missing evidence on a DNS alert") end'
}

scan dns original 0
check_caa
jq -e 'all(.evidence[].dns; .source=="loopback-resolver" and .dnssec=="indeterminate")
    and all(.findings[]; .rule_id=="dns.caa.nodata")' "$lab/result" >/dev/null
baseline=$(apex_digest)
make_dns_keys
make_tls_keys
start_signer
export XDG_CONFIG_HOME="$lab" SSL_CERT_FILE="$lab/ca.pem"
check_direct
start_validator signer/zone.key
use_validator resolver.qureddy.test
check_delegated dns
check_delegated email
check_delegated email --inbox http://127.0.0.1:8025
use_validator mismatch.qureddy.test
check_rejection dns wrong-name
use_validator resolver.qureddy.test
start_validator wrong.key
check_rejection dns wrong-anchor
check_rejection email wrong-anchor
check_events
echo "PASS · live mail DNS, direct signatures, delegated denial, TLS identity and DNSSEC diagnostics"
