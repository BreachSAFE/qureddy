#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Isolated DNS → direct and inherited CLI bundles → ordered JSON and Prisma links.
# Extra live TXT questions → per-destination approval traces in memory.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/email-live-lib.sh"

run=$(printf '%s' "${lab##*.}" | tr '[:upper:]' '[:lower:]')
cat > "$lab/dns/Corefile" <<'EOF'
test.:10553 {
    file /dns/test.zone
}
EOF
# An A record gives a real NODATA response to a child TXT query.
cat > "$lab/dns/test.zone" <<EOF
\$ORIGIN test.
\$TTL 30
@ IN SOA ns.test. hostmaster.test. ( 1 60 30 3600 60 )
@ IN NS ns.test.
ns IN A 127.0.0.1
_dmarc.mail.qureddy IN A 127.0.0.1
_dmarc.qureddy IN TXT "v=DMARC1; p=reject; psd=n; rua=mailto:a@aggregate-$run.test; ruf=mailto:f@failure-$run.test"
EOF
for host in "aggregate-$run" "failure-$run"; do
    echo "_dmarc.$host IN TXT \"v=DMARC1; psd=n\"" >> "$lab/dns/test.zone"
    echo "qureddy.test._report._dmarc.$host IN TXT \"v=DMARC1\"" >> "$lab/dns/test.zone"
done
start_mail_dns 10553
port=$(local_port "$dns" 10553/udp)
printf '{"qureddy.test":%s}\n' "$port" > "$dns_config"
for domain in qureddy.test mail.qureddy.test; do
    [[ ! -e $domain && ! -L $domain ]]
    "$cli" scan email "$domain" --output-dir "$lab/$domain" </dev/null
done

"$python" -I - "$lab" "$port" "$run" <<'PY'
"""Check one canonical scan per domain and the independent approval paths."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

from qureddy.scanners.common.dns_query import resolve_record
from qureddy.scanners.common.dns_resolver import LoopbackResolver
from qureddy.scanners.common.dmarc import assess_dmarc

lab, port, run = sys.argv[1:]
publisher = "_dmarc.qureddy.test"
child = "_dmarc.mail.qureddy.test"
direct = [(publisher, "answer")]
inherited = [*direct, (child, "nodata")]
failed = False
for domain, expected in (("qureddy.test", direct), ("mail.qureddy.test", inherited)):
    folder = Path(lab) / domain
    scan = json.loads((folder / "scan.json").read_text())
    with (folder / "findings.csv").open(newline="") as stream:
        rows = tuple(csv.DictReader(stream))
    dns = {e["id"]: d for e in scan["evidence"] if (d := e.get("dns")) and d["rrtype"] == "TXT"}
    for rule in ("email.dmarc", "email.dmarc.rua", "email.dmarc.ruf"):
        (finding,) = (f for f in scan["findings"] if f["rule_id"] == rule)
        (row,) = (r for r in rows if r["rule_id"] == rule)
        ids = finding["evidence_ids"]
        trace = [(dns[i]["name"], dns[i]["status"]) for i in ids]
        primary = dns[row["evidence_id"]]["name"]
        ok = (
            trace == expected
            and primary == publisher
            and row["evidence_id"] == ids[0]
            and row["evidence_ids"].split() == ids
        )
        print("PASS" if ok else "FAIL", domain, rule, trace, "CSV", primary)
        failed |= not ok

# Live domain collection intentionally avoids following addresses. Ask this zone only.
resolver = LoopbackResolver("test", int(port))
author = f"sender-{run}.mail.qureddy.test"
walk = (publisher, f"_dmarc.{author}", child)
approvals = {}
for tag, host in (("rua", f"aggregate-{run}.test"), ("ruf", f"failure-{run}.test")):
    approvals[tag] = (f"_dmarc.{host}", f"qureddy.test._report._dmarc.{host}")
names = (*walk, *approvals["rua"], *approvals["ruf"])
answers = tuple(resolve_record(name, "TXT", resolver) for name in names)
if not all(answer.usable_response for answer in answers):
    raise SystemExit("Loopback DNS unavailable.")
traces, findings, _ = assess_dmarc(author, {a.name: a.values for a in answers}, ())
for tag, extra in approvals.items():
    rule = f"email.dmarc.{tag}"
    ok = traces[rule] == tuple((name, "TXT") for name in (*walk, *extra)) and any(
        f[0] == f"{rule}.observed" for f in findings
    )
    print("PASS" if ok else "FAIL", rule, "approval trace", traces[rule])
    failed |= not ok
raise SystemExit(int(failed))
PY
