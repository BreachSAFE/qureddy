#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Offline inputs -> QuReddy -> linked findings in JSON, Rich and CBOM.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export QUREDDY_EMAIL_DIR="$work"
fixture=tests/fixtures/email
registry=src/qureddy/data/registry.json

# Preserve the message identity but omit the examination from a saved receipt.
jq '{local:(.local | {run_id, author_domain:.dkim.from_domain,
    message_sha256:.dkim.message_sha256, transport})}' \
    "$fixture/delivery.json" >"$work/receipt.json"

capture() {
    local label=$1 source=$2
    uv run --locked qureddy scan email "$source" --offline \
        --format json --format rich --format cbom -o "$work/$label" >/dev/null
}

scan() {
    local label=$1 source=$2 id
    shift 2
    capture "$label" "$source"
    for id in "$@"; do
        jq -e --arg id "$id" --arg label "$label" --slurpfile catalog "$registry" \
            --slurpfile bom "$work/$label/scan.cdx.json" '
            $catalog[0].rules[$id] as $rule |
            [.findings[] | select(.rule_id == $id)] as $rows |
            (if $label == "sha1" and $id == "email.mime"
             then $rule.outcomes.legacy_digest.remediation else $rule.remediation end) as $action |
            ($rows | length) == 1 and ($rule.references | length) > 0 and
            ($action | length) > 0 and
            ($rows[0] | .remediation == $action and
                (.references | contains($rule.references)) and
                (.evidence_ids | length) > 0) and
            any($bom[0].annotations[]; .text | startswith($rows[0].title + "\n") and
                contains("\nRule ID: " + $id + "\n") and contains("\nEvidence IDs: evidence/"))
        ' "$work/$label/scan.json" >/dev/null || { echo "FAIL $label $id" >&2; exit 1; }
    done
    printf 'PASS  %s · %s\n' "$label" "$*"
}

scan receipt "$work/receipt.json" email.dkim.unexamined
scan arc "$fixture/arc.eml" email.arc email.delivery email.dkim.unsigned
for digest in sha256 sha1; do
    # Only the declared digest changes. No signature verification is implied.
    printf '%s\r\n' 'Received: from a.test by b.test with ESMTPS' \
        'From: sender@qureddy.test' 'MIME-Version: 1.0' \
        "Content-Type: multipart/signed; protocol=\"application/pgp-signature\"; micalg=pgp-$digest; boundary=test" \
        '' '--test' 'Content-Type: text/plain' '' 'Registry regression' '--test--' >"$work/$digest.eml"
    scan "$digest" "$work/$digest.eml" email.received email.mime
done
jq -es '
    map(.findings[] | select(.rule_id == "email.mime")) as $mime |
    ($mime | map(.finding_type) | unique) == ["email.mime.openpgp_signed"] and
    ($mime | map(.severity)) == ["info", "medium"] and
    ($mime[0].title | contains("SHA-1") | not) and ($mime[1].title | contains("SHA-1"))
' "$work"/sha{256,1}/scan.json >/dev/null
grep -Fq 'SHA-1' "$work/sha1/scan.rich.txt"

# The same receipt without negotiated parameters can explicitly record plaintext.
# Changing its wording must preserve the SMTP finding type and exposure decision.
jq '.local.transport |= (del(.tls, .cipher, .group) + {outcome:"plaintext"})' \
    "$work/receipt.json" >"$work/plaintext.json"
capture plaintext "$work/plaintext.json"
jq -e --slurpfile catalog "$registry" '
    $catalog[0].rules["email.smtp.session"].outcomes.plaintext as $text |
    ([$text.label, $text.headline, $text.risk, $text.remediation] |
        all(type == "string" and length > 0)) and
    any(.findings[]; .rule_id == "email.smtp.session" and
        .finding_type == "email.smtp.session.plaintext" and (.title | endswith($text.label))) and
    (.summary.interpretation |
        .hndl_exposure == "at_risk" and (.headline | startswith($text.headline)) and
        .display.evaluation.hndl_risk == $text.risk and .recommended_action == $text.remediation)
' "$work/plaintext/scan.json" >/dev/null
printf 'PASS  Plaintext SMTP retains its finding type, risk and action\n'

# Keep the published MX and substitute a policy pattern that cannot match it.
jq '.sts_policy |= sub("\\*\\.qureddy.test"; "mx.other.test")' \
    "$fixture/profiles/qureddy.test.json" >"$work/mismatch.json"
capture mismatch "$work/mismatch.json"
jq -e --slurpfile catalog "$registry" '
    $catalog[0].rules["email.mta_sts"].outcomes.mismatch as $text |
    ([$text.title, $text.remediation] | all(type == "string" and length > 0)) and
    any(.findings[]; .rule_id == "email.mta_sts" and
        .finding_type == "email.mta_sts.mismatch" and .severity == "medium" and
        .title == $text.title and .remediation == $text.remediation and
        (.evidence_ids | length) > 0)
' "$work/mismatch/scan.json" >/dev/null
printf 'PASS  MTA-STS mismatch uses the registry title and repair advice\n'
