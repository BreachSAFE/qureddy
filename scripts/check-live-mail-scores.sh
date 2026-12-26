#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Compare five projections of a live MailHog message. No mail is sent or saved.
set -euo pipefail
unset QUREDDY_EMAIL_DIR QUREDDY_EMAIL_INBOX
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
cli=$(command -v "${QUREDDY_BIN:-qureddy}") || { echo "QuReddy CLI unavailable." >&2; exit 1; }
python=${cli%/*}/python3
if [[ ! -x $python ]]; then python=python3; fi
zone=${1-qureddy.test}
settings=${XDG_CONFIG_HOME:-"$HOME/.config"}/qureddy/test-dns.json
verifier=$(dirname "$0")/check_live_mail_scores.py

# The plaintext lab has a numeric DNS port. A validator or pin changes the expected coverage.
if [[ $# -gt 1 || ! $zone =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+test$ || -e $zone || -L $zone ]] ||
    ! "$python" -I "$verifier" zone "$zone" "$settings"; then
    echo "Expected a .test zone with a configured numeric loopback port and no matching path." >&2
    exit 1
fi

check_format() {
    local format=$1
    "$cli" scan email "$zone" --inbox http://127.0.0.1:8025 --format "$format" </dev/null 2>/dev/null |
        "$python" -I "$verifier" "$format" "$zone" "$reference"
}

# The reference contains only validated grade fields. Keep the inbox stable during these calls.
reference=''
reference=$(check_format jsonl)
pids=()
for format in csv cbom nuclei ocsf; do
    check_format "$format" &
    pids+=("$!")
done
failed=0
for pid in "${pids[@]}"; do
    wait "$pid" || failed=1
done
exit "$failed"
