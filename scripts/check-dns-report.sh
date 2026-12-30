#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Compare DNS reports and finding exports from a single CLI invocation per target.
# The live example requires DNSSEC validation and authenticated SMTP TLSA records.
set -euo pipefail
umask 077
cli=${QUREDDY_BIN:-qureddy}
snapshot="$(dirname "${BASH_SOURCE[0]}")/../tests/fixtures/dns/snapshot.json"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

render_dns() {
  local target=$1
  shift
  "$cli" scan dns "$@" --format json --format rich --format cbom --format nuclei \
    --format html --format pdf -o "$target"
  jq -e --slurpfile bom "$target/scan.cdx.json" --slurpfile events "$target/scan.nuclei.jsonl" \
    --rawfile rich "$target/scan.rich.txt" '
      . as $scan | .summary.quscore as $s |
      ($bom[0].metadata.properties | map({key:.name,value}) | from_entries) as $p |
      ($s.outcome | type == "string") and ($rich | contains($s.headline)) and
      $p["qureddy:scan.headline"] == $s.headline and
      $p["qureddy:scan.dns_outcome"] == $s.outcome and
      $p["qureddy:scan.quscore_reason"] == $s.reason and
      $p["qureddy:scan.quscore_status"] == $s.status and
      ($p["qureddy:scan.quscore"] | if . then tonumber else null end) == $s.score and
      $p["qureddy:scan.quscore_rating"] == $s.rating and
      ($p["qureddy:scan.quscore_completion_max"] | if . then tonumber else null end) == $s.completion_max and
      ($p["qureddy:dns.policy_factors"] | fromjson | .factors) == $s.factors and
      ($events | length) == (.findings | length) and
      all($events[]; .meta["qureddy:scan_id"] == $scan.scan.scan_id and
        .meta["qureddy:headline"] == $s.headline and
        .meta["qureddy:dns_outcome"] == $s.outcome and
        .meta["qureddy:quscore_reason"] == $s.reason and
        .meta["qureddy:quscore"] == $s.score and .meta["qureddy:quscore_rating"] == $s.rating)
    ' "$target/scan.json" >/dev/null
  pdftotext -layout "$target/report.pdf" "$target/text"
  grep -Fq 'DNS SECURITY ASSESSMENT' "$target/text"
  grep -Fq "$(jq -er '.summary.quscore.headline' "$target/scan.json")" "$target/text"
}

render_dns "$work/live" cloudflare.com
routes=$(jq -er '[.evidence[].dns | select(.rrtype=="MX") | .publication.route_digests[]] | length' "$work/live/scan.json")
[[ $routes -gt 1 ]]
grep -Fq "Signed TLSA records on all $routes mail routes" "$work/live/text"
grep -Fq '<td class="positive">secure</td>' "$work/live/report.html"
grep -Fq '<strong>Authenticated</strong>' "$work/live/report.html"
jq -e --slurpfile bom "$work/live/scan.cdx.json" '
  [.evidence[].dns] as $rows |
  [$bom[0].components[].cryptoProperties.relatedCryptoMaterialProperties | select(.)] as $assets |
  ([$rows[].keys[]?.fingerprint_sha256] | unique) as $keys |
  ([$rows[].details[]?.fingerprint_sha256] | unique) as $signatures |
  ([$rows[] | .delegations[]?.digest, .tlsa[]?.association_digest] | unique) as $digests |
  ([$rows[].rrtype] | contains(["DNSKEY","CDNSKEY","CDS","DS"])) and
  ([$keys, $signatures, $digests] | all(length > 0)) and
  ([$assets[] | select(.type=="public-key").id | ltrimstr("sha256:")] | unique) == $keys and
  ([$assets[] | select(.type=="signature").id | ltrimstr("sha256:")] | unique) == $signatures and
  ([$assets[] | select(.type=="digest").value] | unique) == $digests
' "$work/live/scan.json" >/dev/null
grep -Fq CDNSKEY "$work/live/text"
echo "PASS  Published key, signature and digest inventory agrees across JSON and CycloneDX"
echo "PASS  Live DNSSEC and DANE, $routes authenticated routes"

render_dns "$work/saved" "$snapshot" --offline --theme black
jq -e '(.summary.quscore | .score == 300 and .rating == null and .status == "provisional"
  and .units == 0 and .completion_max == 758) and any(.evidence[].dns; .dnssec == "secure")' "$work/saved/scan.json" >/dev/null
grep -Fq '300 (provisional)' "$work/saved/scan.rich.txt"
grep -Fq 'DNS policy · Provisional' "$work/saved/text"
grep -Fq '<td>secure</td>' "$work/saved/report.html"
if grep -Fq '<td class="positive">secure</td>' "$work/saved/report.html"; then
  echo "An imported label was displayed as live validation" >&2
  exit 1
fi
echo "PASS  Imported DNSSEC status stays neutral"

# Exercise an actual finding even when every live route has authenticated TLSA.
jq '.dns[1].dnssec = "bogus"' "$snapshot" >"$work/reported.json"
render_dns "$work/reported" "$work/reported.json" --offline
jq -es 'length == 1 and .[0].meta["qureddy:dns_outcome"] == "saved" and
  .[0].meta["qureddy:finding_type"] == "dns.dnssec.bogus.reported" and
  .[0].meta["qureddy:quscore"] == 300 and .[0].meta["qureddy:quscore_status"] == "provisional" and
  (.[0].info.description | contains("Provisional DNS policy QuScore 300"))' "$work/reported/scan.nuclei.jsonl" >/dev/null
echo "PASS  Saved DNS diagnostic keeps its source and has no live grade"
jq -e 'all(.findings[]; (.cwe_ids // []) == [])' "$work/reported/scan.json" >/dev/null

# Synthetic RRSIG metadata exercises classification, without claiming signature validation.
jq '.dns = [(.dns[0] | .rrtype = "RRSIG" | .dnssec = "indeterminate" | .values = [
  "MX 5 2 300 20270101000000 20261201000000 1111 qureddy.test. AQID",
  "TXT 5 2 300 20270101000000 20261201000000 1111 qureddy.test. AQID",
  "TXT 3 2 300 20270101000000 20261201000000 2222 qureddy.test. AQID"
])]' "$snapshot" >"$work/legacy.json"
render_dns "$work/legacy" "$work/legacy.json" --offline
jq -e '.summary.quscore | .status == "insufficient" and .score == null and .factors == []' "$work/legacy/scan.json" >/dev/null
jq -e --slurpfile events "$work/legacy/scan.nuclei.jsonl" --slurpfile bom "$work/legacy/scan.cdx.json" '
  [.findings[].cwe_ids[]] as $ids |
  ($ids | sort) == ["CWE-327","CWE-328"] and all(.findings[]; .cvss_score == null) and
  any(.findings[]; .description | contains("MX, TXT")) and
  ([$events[].info.classification["cwe-id"][]] | sort) == ($ids | sort) and
  ([$bom[0].annotations[].subjects[]] | sort) == ["crypto/algorithm/dsa-sha1","crypto/algorithm/rsa-sha1"]
' "$work/legacy/scan.json" >/dev/null
echo "PASS  Legacy methods group by signer, retain covered types and link to their algorithms"

# An operator can supply a known insecure delegation without pinning a public domain to failure.
if [[ -n ${QUREDDY_DNS_INSECURE_MX_DOMAIN:-} ]]; then
  render_dns "$work/gap" "$QUREDDY_DNS_INSECURE_MX_DOMAIN"
  jq -e --slurpfile events "$work/gap/scan.nuclei.jsonl" '
    .summary.quscore as $s |
    [.evidence[] | select(.dns.rrtype == "MX" and .dns.dnssec == "insecure") | .id] as $mx |
    [$events[] | select(.meta["qureddy:finding_type"] == "dns.policy.insecure_mx")] as $gaps |
    ($gaps[0].meta["qureddy:evidence_ids"]) as $ids |
    $s.outcome == "insecure_mx" and ($mx | length) == 1 and ($gaps | length) == 1 and
    $ids[0] == $mx[0] and ($ids | unique | length) == ($ids | length) and
    (if $s.delegation == "parent_missing" then
      ([$mx[0], (.evidence[] | select(.dns.rrtype | IN("DS","CDS","CDNSKEY","DNSKEY")) | .id)] | sort) ==
        ($ids | sort)
    else $ids == $mx end) and
    $gaps[0].info.remediation == $s.remediation and
    ($gaps[0].info.description | contains($mx[0])) and
    ($s.score == null or ($gaps[0].info.description | contains("QuScore \($s.score) (\($s.rating))")))
  ' "$work/gap/scan.json" >/dev/null
  echo "PASS  One insecure MX advisory links to the exact DNS answer"
fi
