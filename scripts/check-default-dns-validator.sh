#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Live CLI regression. Requires Unbound, jq and a DNSSEC-capable network.
# The public example needs a signed MX set and signed TLSA data on all routes.
set -euo pipefail
umask 077
cli=${QUREDDY_BIN:-qureddy}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export XDG_CONFIG_HOME="$scratch" TMPDIR="$scratch"
unset QUREDDY_EMAIL_DIR QUREDDY_EMAIL_INBOX QUREDDY_DNS_MODE
mkdir "$scratch/qureddy"

scan_dns() {
  "$cli" scan dns cloudflare.com --format json </dev/null >"$scratch/report.json"
}

# The published policy can change. Require evidence and complete coverage, not a fixed grade.
scan_dns
jq -e '
  .summary.quscore as $score |
  ($score.score | type) == "number" and $score.gaps == [] and
  any($score.factors[]; .category == "dnssec" and .points > 0) and
  any($score.factors[]; .category == "dane" and .points > 0) and
  any(.evidence[].dns; .rrtype == "MX") and any(.evidence[].dns; .rrtype == "TLSA") and
  all(.evidence[].dns; .source == "loopback-validating-resolver" and .dnssec == "secure")
' "$scratch/report.json" >/dev/null
echo "PASS  Default DNSSEC and DANE coverage"

QUREDDY_DNS_MODE=system scan_dns
jq -e '
  .summary.quscore as $s |
  $s.status == "provisional" and $s.rating == null and
  $s.score == (300 + ((550 * $s.units + 300) / 600 | floor)) and
  (.summary.quscore.gaps | contains(["dnssec", "dane"])) and
  all(.evidence[].dns; .source == "system-resolver" and .dnssec == "indeterminate")
' "$scratch/report.json" >/dev/null
echo "PASS  System DNS cannot supply a grade"

# An invalid mode must never affect saved evidence or permit online acquisition.
snapshot="$(dirname "${BASH_SOURCE[0]}")/../tests/fixtures/dns/snapshot.json"
export QUREDDY_DNS_MODE=bad-mode
"$cli" scan dns "$snapshot" --offline --format json >"$scratch/report.json"
jq -e '.summary.quscore | .status == "provisional" and .score == 300 and .rating == null' "$scratch/report.json" >/dev/null
if scan_dns 2>"$scratch/error"; then
  echo "Invalid DNS mode accepted" >&2
  exit 1
fi
grep -q QUREDDY_DNS_MODE "$scratch/error"
echo "PASS  Offline input bypasses resolver selection and invalid live modes fail"

# The explicit operator profile takes priority. A failed connection must stay failed.
echo '{"port":1,"validator_name":"missing.invalid"}' >"$scratch/qureddy/dns-validator.json"
rc=0
scan_dns || rc=$?
[[ $rc == 2 ]]
jq -e '
  .summary.quscore.score == null and (.evidence | length) > 0 and
  all(.evidence[].dns; .source == "loopback-validating-resolver" and .status == "error")
' "$scratch/report.json" >/dev/null
[[ -z $(find "$scratch" -name 'qureddy-dns-*' -print -quit) ]]
echo "PASS  Explicit validator wins, no downgrade, temporary files removed"
