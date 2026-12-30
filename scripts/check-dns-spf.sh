#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Replay SPF decisions through the public CLI without DNS or SMTP traffic.
set -euo pipefail
umask 077
cli=${QUREDDY_BIN:-qureddy}
snapshot="$(dirname "${BASH_SOURCE[0]}")/../tests/fixtures/dns/snapshot.json"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

check_spf() {
  local name=$1 expected=$2 policy=$3
  local dir="$work/$name"
  jq --arg txt "$policy" '.dns = [.dns[0] | .values = [$txt]]' "$snapshot" > "$dir.json"
  "$cli" scan dns "$dir.json" --offline --format json --format rich --format cbom \
    --format nuclei -o "$dir" >/dev/null
  jq -e --arg state "$expected" --slurpfile events "$dir/scan.nuclei.jsonl" \
    --slurpfile bom "$dir/scan.cdx.json" --rawfile rich "$dir/scan.rich.txt" '
    .evidence[0] as $e | .summary.quscore as $q |
    .scan.total_attempts == 0 and $e.dns.publication.state == $state and
    $q.status == "provisional" and $q.rating == null and
    $q.factors[0].points == (if $state == "observed" then 100 else 0 end) and
    ($events|length) == (.findings|length) and
    (if $state == "broad_pass" then
      .findings[0] as $f | (.findings|length) == 1 and
      $f.rule_id == "dns.spf.broad_pass" and $f.severity == "medium" and
      $f.evidence_ids == [$e.id] and $q.factors[0].source == $e.id and
      ($rich | contains($f.rule_id)) and ($events[0]["template-id"] | endswith($f.finding_hash)) and
      any($bom[0].annotations[]; .text | contains($f.finding_hash))
    else (.findings|length) == 0 end)
  ' "$dir/scan.json" >/dev/null
  echo "PASS  $name"
}

check_spf restrictive observed 'v=spf1 ip4:192.0.2.0/24 -all'
check_spf explicit broad_pass 'v=spf1 +all'
check_spf implicit broad_pass 'v=spf1 all'
check_spf ipv4 broad_pass 'v=spf1 ip4:0.0.0.0/0 -all'
check_spf ipv6 broad_pass 'v=spf1 +ip6:::/0 -all'
check_spf both broad_pass 'v=spf1 ip4:0.0.0.0/0 ip6:::/0 -all'
check_spf blocked observed 'v=spf1 -ip4:0.0.0.0/0 ip4:0.0.0.0/0 -all'
check_spf unreachable observed 'v=spf1 -all ip4:0.0.0.0/0 +all'
check_spf malformed invalid 'v=spf1 ip4:invalid/0 -all'
check_spf softfail review 'v=spf1 ~all'
