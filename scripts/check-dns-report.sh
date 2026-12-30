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
grep -Fq "DANE covers all $routes mail routes" "$work/live/text"
grep -Fq '<td class="positive">secure</td>' "$work/live/report.html"
grep -Fq '<strong>Authenticated</strong>' "$work/live/report.html"
echo "PASS  Live DNSSEC and DANE, $routes authenticated routes"

render_dns "$work/saved" "$snapshot" --offline --theme black
jq -e '.summary.quscore.score == null and any(.evidence[].dns; .dnssec == "secure")' "$work/saved/scan.json" >/dev/null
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
  (.[0].meta | has("qureddy:quscore") | not)' "$work/reported/scan.nuclei.jsonl" >/dev/null
echo "PASS  Saved DNS diagnostic keeps its source and has no live grade"

# An operator can supply a known insecure delegation without pinning a public domain to failure.
if [[ -n ${QUREDDY_DNS_INSECURE_MX_DOMAIN:-} ]]; then
  render_dns "$work/gap" "$QUREDDY_DNS_INSECURE_MX_DOMAIN"
  jq -e --slurpfile events "$work/gap/scan.nuclei.jsonl" '
    .summary.quscore as $s |
    [.evidence[] | select(.dns.rrtype == "MX" and .dns.dnssec == "insecure") | .id] as $mx |
    [$events[] | select(.meta["qureddy:finding_type"] == "dns.policy.insecure_mx")] as $gaps |
    $s.outcome == "insecure_mx" and ($mx | length) == 1 and ($gaps | length) == 1 and
    $gaps[0].meta["qureddy:evidence_ids"] == $mx and $gaps[0].info.remediation == $s.remediation and
    ($gaps[0].info.description | contains($mx[0])) and
    ($s.score == null or ($gaps[0].info.description | contains("QuScore \($s.score) (\($s.rating))")))
  ' "$work/gap/scan.json" >/dev/null
  echo "PASS  One insecure MX advisory links to the exact DNS answer"
fi
