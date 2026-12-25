#!/bin/sh
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Offline reproducer for #1611 and #1640. Exit 1 while a scoped grade is missing
# or insensitive to its evidence. Do not substitute endpoint points for email.
set -eu
umask 077
cd "$(dirname "$0")/.."
export PYTHONPATH="$PWD/src"
fixtures=tests/fixtures/email
lab=$(mktemp -d "${TMPDIR:-/tmp}/email-quscore.XXXXXXXX")
trap 'rm -r "$lab"' EXIT

observe() {
    label=$1
    shift
    # Keep the CLI exit visible even if jq would accept an empty stream.
    uv run --locked python -m qureddy scan email "$@" --format json > "$lab/scan.json"
    jq -ce --arg label "$label" '
        .summary.interpretation as $i | {
            label: $label,
            kex: $i.axes.key_exchange,
            exposure: $i.hndl_exposure,
            peer: [$i.reason_codes[] | select(startswith("smtp_certificate_")) |
                   ltrimstr("smtp_certificate_")][0],
            dkim: [.findings[].dkim.verdict // empty],
            action: $i.hygiene_status,
            status: .summary.quscore.status,
            scope: .summary.quscore.scope,
            score: .summary.quscore.score
        }
    ' "$lab/scan.json" >> "$lab/rows.jsonl"
}

receipt() {
    jq -e "$2" "$fixtures/delivery.json" > "$lab/receipt.json"
    observe "$1" "$lab/receipt.json"
}

# Change exactly one reported fact per comparison. A saved verifier result
# differs from a local signature check over the original message bytes.
receipt hybrid '.'
receipt classical '.local.transport.group = "X25519"'
receipt signature_fail '.local.dkim.verified = false'
receipt certificate_fail '.local.transport.certificate_validation = "fail"'
observe unchecked "$fixtures/delivery.eml"
observe verified "$fixtures/delivery.eml" --dkim-key "$fixtures/delivery-key.txt"
observe stdin - --dkim-key "$fixtures/delivery-key.txt" < "$fixtures/delivery.eml"

jq -r '[.label, .kex, .exposure, .peer, (.dkim|join(",")), .action, .scope, (.score // .status)]
       | map(. // "-") | @tsv' "$lab/rows.jsonl" |
    awk -F '\t' 'BEGIN { fmt="%-17s %-10s %-10s %-8s %-10s %-14s %-10s %s\n"
        printf fmt, "Input", "KEX", "Exposure", "Peer", "DKIM", "Hygiene", "Scope", "Score/status" }
        { printf fmt, $1, $2, $3, $4, $5, $6, $7, $8 }'

# Compare decisions and direction without prescribing numeric weights.
jq -s -r '
    def scoped: (.score | type == "number") and
        (.scope | type == "string" and length > 0 and . != "domain" and . != "endpoint");
    INDEX(.label) |
    {
        "SMTP exchange changes exposure independently of DKIM":
            (.hybrid.kex == "hybrid" and .classical.kex == "classical" and
             .hybrid.exposure == "protected" and .classical.exposure == "at_risk" and
             .hybrid.dkim == ["pass"] and .classical.dkim == .hybrid.dkim),
        "DKIM and peer failures remain distinct on the same hop":
            (.signature_fail.dkim == ["fail"] and .signature_fail.peer == .hybrid.peer and
             .certificate_fail.peer == "fail" and .certificate_fail.dkim == ["pass"] and
             all(.signature_fail, .certificate_fail; .kex == "hybrid" and .action == "action_needed" and .status == "adverse")),
        "File and stdin agree on a supplied-key check":
            (.unchecked.dkim == ["unchecked"] and .verified.dkim == ["pass"] and
             .verified.kex == "unknown" and (.verified | del(.label)) == (.stdin | del(.label))),
        "#1611 scoped delivery grades distinguish hybrid and classical":
            ((.hybrid | scoped) and (.classical | scoped) and
             .hybrid.scope == .classical.scope and .hybrid.score > .classical.score),
        "#1640 verified message has its own grade, unchecked header receives declaration points only":
            ((.verified | scoped) and .verified.scope != .hybrid.scope and
             .unchecked.score == 361 and .unchecked.status == "limited")
    } | to_entries[] | (if .value then "PASS" else "FAIL" end) + "  " + .key
' "$lab/rows.jsonl" > "$lab/checks"
cat "$lab/checks"
if grep -q '^FAIL' "$lab/checks"; then exit 1; fi
