#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Compare two real IKE output bundles offline, including their HTML and PDF exports.
set -euo pipefail
observed=${1:?usage: check-ike-reports.sh IKEV1_BUNDLE REJECTION_ONLY_BUNDLE}
rejected=${2:?missing rejection-only bundle}

jq -e '
  .summary.quscore as $q |
  $q.scope == "ikev1" and $q.score == 300 and $q.rating == "F" and
  ($q.factors | length) == 1 and $q.factors[0].points == 0 and
  any(.evidence[]; .id == $q.factors[0].source and .protocol_version == "IKEv1"
      and .evidence_type == "ike.mode.responded" and .failure_category == null)
' "$observed/scan.json" >/dev/null
links=$(pdfinfo -url "$observed"/*.pdf)
text=$(pdftotext -raw "$observed"/*.pdf -)
grep -Fq "IKEv1 exposure" <<<"$text"
grep -Fq "QuScore total · F 300" <<<"$text"
grep -Fq "CWE-327" <<<"$text"
for ref in rfc9395.html#section-3 NIST.SP.800-77r1.pdf#page=52 definitions/327.html; do
    grep -Fq "$ref" "$observed"/*.html
    grep -Fq "$ref" <<<"$links"
done

jq -e '.scan.status == "rejected" and .summary.quscore == null' "$rejected/scan.json" >/dev/null
text=$(pdftotext -raw "$rejected"/*.pdf -)
grep -Fq "Ungraded" <<<"$text"
if grep -Fq "RFC 9395" "$rejected"/*.html || grep -Fq "RFC 9395" <<<"$text"; then
    echo "Rejected proposals cannot establish IKEv1 support" >&2
    exit 1
fi
