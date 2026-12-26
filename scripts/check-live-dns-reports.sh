#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Exercise #1914 with a live TXT verdict and an MX diagnostic in both input orders.
set -euo pipefail
source "$(dirname "$0")/mail-trust-lib.sh"

capture() {
    make_dns_keys
    make_tls_keys
    start_signer
    start_validator wrong.key
    export XDG_CONFIG_HOME="$lab" SSL_CERT_FILE="$lab/ca.pem"
    use_pin wrong.key
    cp "$lab/qureddy/test-dns.json" "$lab/pin.json"
    use_validator resolver.qureddy.test
    python -I - "$lab" "$zone" <<'PY'
import json
import sys
from pathlib import Path

from qureddy.core.email import EmailReceipt
from qureddy.scanners.common.dns_query import resolve_record
from qureddy.scanners.common.dns_resolver import LoopbackResolver

root, zone = Path(sys.argv[1]), sys.argv[2]
def resolver(path):
    return LoopbackResolver(zone, json.loads((root / path).read_text())[zone])

txt = resolve_record(zone, "TXT", resolver("pin.json"))
mx = resolve_record(zone, "MX", resolver("qureddy/test-dns.json"))
print(f"Live TXT {txt.status}/{txt.dnssec}, MX {mx.status}/{mx.dnssec} EDE {mx.ede_codes}")
if (txt.status, txt.dnssec) != ("answer", "bogus"):
    raise SystemExit("Missing failed local pin check")
if (mx.status, mx.dnssec) != ("error", "indeterminate") or 6 not in mx.ede_codes:
    raise SystemExit("Missing diagnostic from the loopback validator")
receipt = EmailReceipt(domain=zone, dns=(mx, txt))
(root / "forward.json").write_text(receipt.model_dump_json(exclude_unset=True))
PY
}

render() {
    local format
    for format in json sarif ocsf; do
        "$cli" scan email "$lab/forward.json" --offline --format "$format" </dev/null > "$lab/forward.$format.out"
    done
    # The email collector orders questions. Reverse the actual findings at the renderer boundary.
    python -I - "$lab" <<'PY'
import sys
from pathlib import Path

from qureddy.core.models import ScanResult
from qureddy.output.ocsf import render_ocsf
from qureddy.output.sarif import render_sarif

root = Path(sys.argv[1])
scan = ScanResult.model_validate_json((root / "forward.json.out").read_bytes())
reverse = scan.model_copy(update={"findings": tuple(reversed(scan.findings))})
for name, renderer in (("sarif", render_sarif), ("ocsf", render_ocsf)):
    with (root / f"reverse.{name}.out").open("w") as stream:
        renderer(reverse, stream)
PY
}

get_rule() {
    local order=$1
    jq -ec '.runs[0].tool.driver.rules | map(select(.id=="dns.dnssec.bogus")) |
        select(length==1) | .[0]' "$lab/$order.sarif.out" > "$lab/$order.rule"
    jq -r --arg order "$order" '"\($order) rule = \(.name)"' "$lab/$order.rule"
}

check_results() {
    local order=$1
    jq -e --slurpfile s "$lab/$order.sarif.out" --slurpfile o "$lab/$order.ocsf.out" '
        def alerts: select(.rule_id=="dns.dnssec.bogus");
        def field($name): .enrichments[] | select(.name==$name) | .data;
        [.findings[] | alerts] as $expected |
        $s[0].runs[0] as $run |
        [$run.results[] | select(.ruleId=="dns.dnssec.bogus")] as $sarif |
        [$o[] | select(.finding_info.types==["dns.dnssec.bogus"])] as $ocsf |
        ($expected | map(.finding_type) | sort) ==
            ["dns.dnssec.bogus.reported","dns.dnssec.bogus.reported_ede"] and
        ($expected | map(.finding_hash) | unique | length)==2 and
        ($sarif|length)==2 and ($ocsf|length)==2 and
        all($expected[]; . as $f |
            any($sarif[];
                $run.tool.driver.rules[.ruleIndex].id==$f.rule_id and
                .message.text==$f.description and .fingerprints.finding_hash==$f.finding_hash and
                .properties.finding_id==$f.id and .properties.finding_type==$f.finding_type and
                .properties.probe_identity==$f.probe_identity and .properties.evidence_ids==$f.evidence_ids) and
            any($ocsf[];
                .finding_info.uid==$f.id and .message==$f.description and
                field("finding_type").finding_type==$f.finding_type and
                field("probe_identity").probe_identity==$f.probe_identity and
                field("finding_info.uid").evidence_ids==$f.evidence_ids))' "$lab/forward.json.out" >/dev/null
}

capture
render
get_rule forward
get_rule reverse
failures=0
for order in forward reverse; do
    if check_results "$order"; then echo "$order SARIF and OCSF links and subtypes PASS"
    else echo "$order result metadata FAIL"; failures=$((failures+1)); fi
done
if cmp -s "$lab/forward.rule" "$lab/reverse.rule" &&
    jq -e 'tostring | test("qureddy[.]test|\\b(MX|TXT)\\b"; "i") | not' "$lab/forward.rule" >/dev/null; then
    echo 'Stable DNSSEC rule PASS'
else
    echo 'Shared rule depends on one question FAIL'
    failures=$((failures+1))
fi
exit "$failures"
