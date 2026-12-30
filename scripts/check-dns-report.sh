#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Compare native DNS evidence with the shared HTML/PDF renderer.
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
  "$cli" scan dns "$@" --format json --format html --format pdf -o "$target"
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
