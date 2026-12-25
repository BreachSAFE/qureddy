#!/bin/sh
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Local MailHog (SMTP 1025 -> HTTP 8025) -> saved .eml -> QuReddy JSON -> jq
# Leaves four tagged .test messages in MailHog. No mailbox listing or deletion.
set -eu
umask 077
cd "$(dirname "$0")/.."
lab=$(mktemp -d)
trap 'rm -r "$lab"' EXIT
export UV_OFFLINE=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/src"
export QUREDDY_EMAIL_DIR="$lab"
fixtures=tests/fixtures/email
mkdir "$lab/keys"
# ARC keys are selected by owner. Isolate the lookup from the caller's profile.
cp "$fixtures/arc-key.txt" "$lab/keys/arc._domainkey.qureddy.test.txt"

check_message() {
    name=$1
    verdict=$2
    shift 2
    uv run --locked python scripts/mailhog_roundtrip.py "$name" > "$lab/$name.eml"
    uv run --locked python -m qureddy scan email "$lab/$name.eml" "$@" \
        --format json > "$lab/scan.json"
    jq -er --arg name "$name" --arg verdict "$verdict" '
        .summary.quscore as $q |
        [.evidence[].email.arc // empty] as $arc |
        if $q.scope != "message" or $q.dkim != [$verdict]
            then error("\($name) unexpected scope or DKIM verdict")
        elif $q.transport != "unreported" or $q.smtp_tls_points != null
            or .summary.interpretation.axes.key_exchange != "unknown"
            or any(.evidence[]; .email.transport != null)
            then error("\($name) inferred transport from a message")
        elif (if $verdict == "pass" then $q.score != 606
              else $q.score != null or $q.status != "adverse" end)
            then error("\($name) unexpected message QuScore")
        elif $name == "arc" and ([$arc[] | [.sets, .verification]] != [[2, "pass"]])
            then error("Expected two verified ARC sets")
        else "PASS  \($name)  DKIM=\($q.dkim[0])  ARC=\($arc[0].verification // "-")"
            + "  QuScore=\($q.score // "-") \($q.rating // $q.status)"
            + "  scope=\($q.scope)  SMTP TLS=\($q.transport)"
        end
    ' "$lab/scan.json"
}

check_message signed pass --offline --dkim-key "$fixtures/delivery-key.txt"
check_message changed fail --offline --dkim-key "$fixtures/delivery-key.txt"
check_message unsigned unsigned --offline
check_message arc unsigned
