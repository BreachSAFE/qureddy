#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Compare each native output with the same scan, preserving duplicate counts.

check_finding_links() {
    jq -e '
        (.evidence | INDEX(.id)) as $e |
        .scan.status == "completed" and .summary.finding_count > 0 and
        .summary.finding_count == (.findings | length) and
        ($e | length) == (.evidence | length) and
        (.findings | unique_by(.id) | length) == .summary.finding_count and
        all(.findings[]; . as $f |
            (.finding_hash | test("^[0-9a-f]{64}$")) and
            (.evidence_ids | length) > 0 and
            all(.evidence_ids[]; $e[.].asset_id == $f.asset_id))
    ' scan.json >/dev/null || die "$1 incomplete scan or unresolved finding evidence"
}

check_reports() {
    jq -en --slurpfile doc scan.json --slurpfile lines scan.jsonl \
        --slurpfile nuclei scan.nuclei.jsonl --slurpfile ocsf scan.ocsf.jsonl \
        --slurpfile sarif scan.sarif --slurpfile bom scan.cdx.json '
        $doc[0] as $scan | $scan.findings as $rows | $scan.summary.quscore.score as $score |
        # Only findings linked to the scored TLS cipher carry a per-finding score.
        ([$scan.summary.quscore.factors[]? | select(.category == "cipher") | .source]) as $paths |
        ($rows | map({key:.id, value:(
            if $scan.target.scheme != "tls" or (.evidence_ids | index($paths[0])) != null
            then $score else null end
        )}) | from_entries) as $scores |
        ($rows | map(.finding_hash) | sort) as $hashes |
        ($rows | map([.id, .finding_hash, .evidence_ids]) | sort) as $links |
        ($bom[0].metadata.properties | map({key:.name,value}) | from_entries) as $props |
        def expect($condition; $reason): if $condition then . else error($reason) end;
        expect(all($doc, $sarif, $bom, $sarif[0].runs; length == 1);
            "Expected one scan, one SARIF run and one CBOM") |
        expect(($lines | map(select(.type == "scan_summary")) | length) == 1 and
            $lines[-1].type == "scan_summary" and $lines[-1].scan_id == $scan.scan.scan_id and
            $lines[-1].quscore == $scan.summary.quscore; "JSONL summary differs") |
        expect($lines[-1].total_attempts == $scan.scan.total_attempts;
            "#600 JSONL lost the recorded attempt count") |
        expect(([$lines[:-1][] | select(.type != "tls13_ciphersuite") | .finding_hash] | sort)
            == $hashes; "JSONL finding hashes differ") |
        expect(([$sarif[0].runs[0].results[] | [.properties.finding_id, .fingerprints.finding_hash,
            .properties.evidence_ids]] | sort) == $links; "SARIF finding evidence differs") |
        expect(([$nuclei[].meta | [."qureddy:finding_id", ."qureddy:finding_hash",
            ."qureddy:evidence_ids"]] | sort) == $links; "Nuclei finding evidence differs") |
        expect(([$ocsf[].finding_info.uid] | sort) == ($rows | map(.id) | sort);
            "OCSF finding IDs differ") |
        expect($bom[0].specVersion == "1.7" and $props["qureddy:scan.id"] == $scan.scan.scan_id and
            $props["qureddy:scan.finding_count"] == ($rows | length | tostring);
            "CBOM identity or count differs") |
        expect($scan.target.scheme != "tls" or
            (($paths | length) == 1 and ($paths[0] | type) == "string" and
             any($rows[]; (.evidence_ids | index($paths[0])) != null));
            "TLS cipher evidence missing from findings") |
        expect(all($nuclei[].meta; ."qureddy:quscore" == $scores[."qureddy:finding_id"]) and
            all($sarif[0].runs[0].results[].properties; .quscore == $scores[.finding_id]) and
            all($ocsf[]; .finding_info.uid as $id |
                [.enrichments[] | select(.type == "qureddy_assessment") | .data.quscore] ==
                (if $scan.target.scheme == "tls" and $scores[$id] == null
                 then [] else [$score] end)) and
            ($props["qureddy:scan.quscore"] | if . == null then . else tonumber end) == $score;
            "QuScore differs from canonical JSON") | true
    ' >/dev/null || die "$1 output consistency"
}

check_csv() {
    # CSV fields can contain literal newlines and commas. Use a CSV reader.
    ruby -rcsv -rjson -e '
        scan = JSON.parse(File.read("scan.json"))
        rows = CSV.read("scan.csv", headers: true)
        reported = rows.map { |row| row.values_at("scan_id", "finding_id", "finding_hash") }
        expected = scan.fetch("findings").map do |finding|
            [scan.fetch("scan").fetch("scan_id"), finding.fetch("id"), finding.fetch("finding_hash")]
        end
        abort "CSV identity mismatch" unless reported.sort == expected.sort
        # check_reports already compared these per-finding scores with native evidence.
        scores = File.foreach("scan.nuclei.jsonl").to_h do |line|
            meta = JSON.parse(line).fetch("meta")
            [meta.fetch("qureddy:finding_id"), meta["qureddy:quscore"].to_s]
        end
        abort "CSV score mismatch" unless rows.all? { |r| r["quscore_score"].to_s == scores.fetch(r["finding_id"]) }
        if scan.dig("target", "scheme") == "eth"
            id = scan.fetch("assets").first.fetch("locator")
            abort "CSV lost the wallet account" unless rows.all? { |r| r["Resource ID"] == id }
        end
    ' || die "$1 CSV projection"
}

run_bundle() {
    local label=$1 scanner=$2 target=$3 rc
    shift 3
    say "RUN   $label · qureddy scan $scanner $target"
    "$timeout_cmd" 90 uv run --locked qureddy scan "$scanner" "$target" "$@" \
        --format rich4 --format sarif --format ocsf --format nuclei --output-dir "$work/$label" \
        </dev/null >"$work/$label.stdout" 2>"$work/$label.stderr" || {
        rc=$?
        tail -n 8 "$work/$label.stderr" >&2
        die "$label CLI exited $rc"
    }
    [[ ! -s "$work/$label.stdout" ]] || die "$label unexpected stdout in bundle mode"
    (
        cd "$work/$label"
        check_finding_links "$label"
        jq -r '"      findings=\(.findings|length) evidence=\(.evidence|length) score=\(.summary.quscore.score // "ungraded")"' scan.json
    )
    labels+=("$label")
}

# Diagnose the scenario before export parity. An unrelated missing JSONL
# field must not hide the failure of a signer or account assertion.
check_exports() {
    local label
    for label in "${labels[@]}"; do
        (
            cd "$work/$label"
            [[ -s scan.rich.txt ]] || die "$label missing Rich report"
            check_reports "$label"
            check_csv "$label"
        )
    done
    say "PASS  ${#labels[@]} bundles · JSON, JSONL, CSV, CBOM, SARIF, OCSF, Nuclei and Rich"
}
