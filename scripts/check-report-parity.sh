#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Compare exports produced by one CLI result. No new connections or saved inputs.
set -euo pipefail
umask 077
[[ $# -gt 0 ]] || { echo "Usage: bash $0 BUNDLE [BUNDLE ...]" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
csv=$(mktemp "${TMPDIR:-/tmp}/qureddy-parity.XXXXXXXX")
trap 'rm -- "$csv"' EXIT

# Read multiline fields with a CSV parser. Keep only the columns under test.
csv_projection() {
    ruby -rcsv -rjson -e '
        fields = %w[scan_id finding_id finding_hash asset_id evidence_ids algorithm confidence
                    primitive key_size nist_quantum_security_level]
        CSV.open(ARGV.fetch(0), headers: true) do |rows|
            rows.each do |row|
                record = row.to_h.select { |k,_| fields.include?(k) }
                record["evidence_ids"] = row["evidence_ids"].to_s.split
                %w[key_size nist_quantum_security_level].each do |field|
                    record[field] = Integer(row[field], 10) if row[field]
                end
                puts JSON.generate(record)
            end
            abort "Missing CSV headings" unless (fields - rows.headers).empty?
            abort "Duplicate CSV headings" unless rows.headers.uniq == rows.headers
        end
    ' "$1"
}

rc=0
for bundle in "$@"; do
    csv_projection "$bundle/scan.csv" >"$csv" || exit 2
    summary=$(jq -c -s --slurpfile csv "$csv" --slurpfile lines "$bundle/scan.jsonl" \
        --slurpfile nuclei "$bundle/scan.nuclei.jsonl" \
        --slurpfile sarif "$bundle/scan.sarif" \
        --slurpfile ocsf "$bundle/scan.ocsf.jsonl" \
        --slurpfile bom "$bundle/scan.cdx.json" \
        -f "$here/cli-regressions/parity.jq" "$bundle/scan.json") || exit 2
    printf '%s\n' "$summary"
    jq -e '.differences == {}' <<<"$summary" >/dev/null || rc=1
done
exit "$rc"
