#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Compare exports produced by one CLI result. No new connections or saved inputs.
set -euo pipefail
umask 077
[[ $# -gt 0 ]] || { echo "Usage: bash $0 BUNDLE [BUNDLE ...]" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/qureddy-parity.XXXXXXXX")
trap 'rm -f -- "$work/csv" "$work/rebuilt"; rmdir -- "$work"' EXIT

# Rebuild only from scan.json, then compare sibling artifacts without echoing PEM.
rebuild_cbom() {
    uv run --locked --offline --no-sync --directory "$here/.." python -Es -c '
import json
import sys
from pathlib import Path

from scripts.bundle_json import certificate_differences, read_object, validate_manifest, validated_scan
from qureddy.core.errors import CbomError
from qureddy.output.cbom import build_cbom_payload
from qureddy.output.tls13_suites import tls13_suite_rows

try:
    result = validated_scan(read_object(sys.stdin.buffer.read(), "scan.json"))
    directory = Path(sys.argv[1])
    differences = certificate_differences(result, directory)
    try:
        validate_manifest(directory)
    except (ValueError, OSError):
        differences["manifest.json"] = 1
    json.dump({
        "cbom": build_cbom_payload(result),
        "suites": tls13_suite_rows(result),
        "bundle": differences,
    }, sys.stdout)
except (ValueError, OSError, CbomError, KeyError, AttributeError) as error:
    raise SystemExit(f"Cannot replay scan.json ({type(error).__name__})") from None
' "$1"
}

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
    csv_projection "$bundle/findings.csv" >"$work/csv" || exit 2
    rebuild_cbom "$(cd "$bundle" && pwd)" <"$bundle/scan.json" >"$work/rebuilt" || exit 2
    summary=$(jq -ce -s --slurpfile csv "$work/csv" --slurpfile lines "$bundle/scan.jsonl" \
        --slurpfile nuclei "$bundle/scan.nuclei.jsonl" \
        --slurpfile sarif "$bundle/scan.sarif" \
        --slurpfile ocsf "$bundle/scan.ocsf.jsonl" \
        --slurpfile bom "$bundle/scan.cdx.json" \
        --slurpfile rebuilt "$work/rebuilt" \
        -f "$here/cli-regressions/parity.jq" "$bundle/scan.json") || exit 2
    printf '%s\n' "$summary"
    jq -e '.differences == {}' <<<"$summary" >/dev/null || rc=1
done
exit "$rc"
