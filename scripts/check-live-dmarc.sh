#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Live .test DNS answers → private short-lived receipt → CLI JSON → exact DMARC links.
set -euo pipefail
umask 077
unset QUREDDY_EMAIL_DIR QUREDDY_EMAIL_INBOX
cli=$(command -v "${QUREDDY_BIN:-qureddy}")
python=${cli%/*}/python3
settings=${XDG_CONFIG_HOME:-"$HOME/.config"}/qureddy/test-dns.json
jq -e '.["qureddy.test"] == 15553' "$settings" >/dev/null
lab=$(mktemp -d /tmp/qureddy-dmarc.XXXXXXXX)
server=
cleanup() {
    if [[ -n $server ]]; then docker rm -f "$server" >/dev/null; fi
    rm -rf "$lab"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# Answer only this private zone. No upstreams or changes to the operator's resolver.
mkdir "$lab/dns"
cat > "$lab/dns/Corefile" <<'EOF'
test.:10553 {
    file /dns/test.zone
}
EOF
cat > "$lab/dns/test.zone" <<'EOF'
$ORIGIN test.
$TTL 60
@ IN SOA ns.test. hostmaster.test. ( 1 60 30 3600 60 )
@ IN NS ns.test.
ns IN A 127.0.0.1
_dmarc IN A 127.0.0.1
_dmarc.lab IN A 127.0.0.1
_dmarc.direct.lab IN TXT "v=DMARC1; p=reject; psd=n; rua=mailto:a@aggregate.test; ruf=mailto:f@failure.test"
_dmarc.aggregate IN TXT "v=DMARC1; psd=n"
_dmarc.failure IN TXT "v=DMARC1; psd=n"
direct.lab.test._report._dmarc.aggregate IN TXT "v=DMARC1"
direct.lab.test._report._dmarc.failure IN TXT "v=DMARC1"
_dmarc.parent IN TXT "v=DMARC1; p=reject; sp=quarantine; np=none; psd=n"
_dmarc.middle.parent IN TXT "other"
child.middle.parent IN TXT "other"
child.middle.parent IN MX 10 ns.test.
_dmarc.child.invalid.lab IN TXT "unrelated"
_dmarc.invalid.lab IN TXT "v=DMARC1; p=reject; p=none"
_dmarc.orphan.lab IN TXT "other"
_dmarc.absent IN TXT "other"
EOF
server=$(docker run -d --pull=never --read-only --user "$(id -u):$(id -g)" \
    -v "$lab/dns:/dns:ro" -p 127.0.0.1::10553/udp \
    coredns/coredns@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26 -conf /dns/Corefile)
binding=$(docker port "$server" 10553/udp)
[[ $binding =~ ^127\.0\.0\.1:[0-9]+$ ]]

# Direct collection stops early by design. A receipt can also contain other answers.
"$python" -I - "$lab" "${binding##*:}" <<'PY'
import sys
from pathlib import Path

from qureddy.core.email import EmailReceipt
from qureddy.scanners.common.dns_query import resolve_record
from qureddy.scanners.common.dns_resolver import LoopbackResolver

root = Path(sys.argv[1])
zone = LoopbackResolver("test", int(sys.argv[2]))
lab = LoopbackResolver("qureddy.test", 15553)


def collect(domain, *questions):
    rows = []
    for question in questions:
        kind, _, name = question.partition(":")
        resolver = lab if lab.contains(name) else zone
        row = resolve_record(name, kind, resolver)
        if not row.usable_response:
            raise SystemExit(f"Loopback DNS unavailable for {question}")
        rows.append(row)
    receipt = EmailReceipt(domain=domain, dns=tuple(rows))
    (root / f"{domain}.json").write_text(receipt.model_dump_json(exclude_unset=True))


top = "TXT:_dmarc.test"
parent = "TXT:_dmarc.parent.test"
collect("qureddy.test", top, "TXT:_dmarc.qureddy.test")
collect("direct.lab.test", top, "TXT:_dmarc.lab.test", "TXT:_dmarc.direct.lab.test",
        "TXT:_dmarc.aggregate.test", "TXT:direct.lab.test._report._dmarc.aggregate.test",
        "TXT:_dmarc.failure.test", "TXT:direct.lab.test._report._dmarc.failure.test",
        "MX:_dmarc.direct.lab.test")
collect("child.middle.parent.test", top, parent, "TXT:_dmarc.middle.parent.test",
        "TXT:_dmarc.child.middle.parent.test", "TXT:child.middle.parent.test",
        "MX:child.middle.parent.test", "MX:_dmarc.parent.test")
collect("ghost.parent.test", "MX:ghost.parent.test", "TXT:_dmarc.ghost.parent.test", parent)
collect("child.invalid.lab.test", "TXT:_dmarc.child.invalid.lab.test", "TXT:_dmarc.invalid.lab.test", top)
collect("invalid.lab.test", "TXT:_dmarc.invalid.lab.test", "TXT:_dmarc.lab.test", top)
collect("orphan.lab.test", "TXT:_dmarc.orphan.lab.test", top)
collect("absent.test", "TXT:_dmarc.absent.test", top)
PY

failed=0
verify_links() {
    local domain=$1 rule=$2 status=$3 request=$4
    shift 4
    if ! "$cli" scan email "$lab/$domain.json" --offline --format json </dev/null |
        jq -er --arg domain "$domain" --arg rule "$rule" --arg status "$status" \
            --arg request "$request" --args '
            INDEX(.evidence[] | select(.dns); .id) as $rows |
            [.findings[] | select(.rule_id == $rule)] as $matches |
            $matches[0] as $finding |
            def question: $rows[.].dns | .rrtype + ":" + .name;
            [$finding.evidence_ids[] | question] as $links |
            [.summary.quscore.factors[]? | .source | question] as $sources |
            if ($matches | length) != 1 or $finding.finding_type != ($rule + "." + $status)
                or ($links | sort) != ($ARGS.positional | sort)
                or ($finding.dmarc_request // "-") != $request
                or (($request != "-" or $status == "invalid") and ($links[0] != $ARGS.positional[0] or
                    ($sources | index($links[0])) == null))
            then error("\($domain) \($rule) \($finding.finding_type) links=\($links) factors=\($sources)")
            else "PASS \($domain) \($finding.finding_type) \($links)" end' "$@"; then
        failed=1
    fi
}

policy=TXT:_dmarc.direct.lab.test
verify_links qureddy.test email.dmarc observed reject TXT:_dmarc.qureddy.test
verify_links direct.lab.test email.dmarc observed reject "$policy"
verify_links direct.lab.test email.dmarc.rua observed - "$policy" \
    TXT:_dmarc.aggregate.test TXT:direct.lab.test._report._dmarc.aggregate.test
verify_links direct.lab.test email.dmarc.ruf observed - "$policy" \
    TXT:_dmarc.failure.test TXT:direct.lab.test._report._dmarc.failure.test
verify_links child.middle.parent.test email.dmarc observed quarantine TXT:_dmarc.parent.test \
    TXT:_dmarc.child.middle.parent.test TXT:_dmarc.middle.parent.test \
    TXT:child.middle.parent.test MX:child.middle.parent.test
verify_links ghost.parent.test email.dmarc review none TXT:_dmarc.parent.test \
    TXT:_dmarc.ghost.parent.test MX:ghost.parent.test
verify_links child.invalid.lab.test email.dmarc invalid - TXT:_dmarc.invalid.lab.test TXT:_dmarc.child.invalid.lab.test
verify_links invalid.lab.test email.dmarc invalid - TXT:_dmarc.invalid.lab.test
verify_links orphan.lab.test email.dmarc unassessed - TXT:_dmarc.orphan.lab.test
verify_links absent.test email.dmarc missing - TXT:_dmarc.absent.test TXT:_dmarc.test
exit "$failed"
