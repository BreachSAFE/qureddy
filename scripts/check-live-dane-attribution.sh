#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Issue 1932. Check the route behind the score and CSV against an ephemeral DNS authority.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/email-live-lib.sh"

cases=(single mixed mx healthy unknown malformed combined badmx)
# Sign fresh MX and TLSA RRsets. Leave the failed records unsigned under a pinned key.
"$python" -I - "$lab/dns" "${cases[@]}" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

import dns.zone
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from qureddy.scanners.common.dns_verify import dnssec_imports

with dnssec_imports():
    import dns.dnssec

root = Path(sys.argv[1])
config = {}
for kind in sys.argv[2:]:
    domain = f"{kind}.test"
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key()
    pin = dns.dnssec.make_dnskey(public, "ECDSAP256SHA256", flags=257)
    spki = public.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    digest = hashlib.sha256(spki).hexdigest()
    content = """
@ 60 IN SOA ns hostmaster 1 60 30 3600 60
@ 60 IN NS ns
ns 60 IN A 127.0.0.1
@ 60 IN MX 10 z
"""
    if kind == "badmx":
        content += "@ 60 IN MX 0 .\n"
    if kind != "unknown":
        content += f"_25._tcp.z 60 IN TLSA 3 1 1 {digest}\n"
    if kind == "malformed":
        content += "@ 60 IN MX 20 a\n_25._tcp.a 60 IN TLSA 3 1 0 01\n"
    if kind == "mixed":
        content += f"@ 60 IN MX 20 a\n_25._tcp.a 60 IN TLSA 3 1 1 {digest}\n"
    zone = dns.zone.from_text(content, origin=domain + ".", relativize=False)
    dns.dnssec.sign_zone(zone, keys=[(private, pin)], lifetime=3600)
    if kind in {"single", "mixed"}:
        zone.delete_rdataset(f"_25._tcp.z.{domain}.", "RRSIG", "TLSA")
    if kind == "mx":
        zone.delete_rdataset(domain + ".", "RRSIG", "MX")
    zone.to_file(str(root / domain), relativize=False)
    config[domain] = {"dnskey": pin.to_text()}
zones = "".join(f"    file /dns/{name} {name}\n" for name in config)
(root / "Corefile").write_text(".:10553 {\n" + zones + "}\n")
(root / "pins").write_text(json.dumps(config))
PY
start_mail_dns 10553
port=$(local_port "$dns" 10553/udp)
jq --argjson port "$port" 'map_values(. + {port: $port})' "$lab/dns/pins" > "$dns_config"

"$python" -I - "${cases[@]}" <<'PY'
import csv
import io
import os
import sys
from pathlib import Path

from qureddy.core.email import EmailReceipt
from qureddy.core.models import ScanResult
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.scanners.common.dns_resolver import mail_resolver
from qureddy.scanners.common.dns_routes import mail_routes
from qureddy.scanners.email.report import import_email


def check(domain, rows, state, expected, points):
    receipt = EmailReceipt(domain=domain, dns=rows)
    path = Path(os.environ["XDG_CONFIG_HOME"]) / "capture.json"
    path.write_text(receipt.model_dump_json(exclude_none=True))
    report = import_email(None, path)
    assert ScanResult.model_validate_json(report.model_dump_json()) == report
    (finding,) = [f for f in report.findings if f.rule_id == "email.dane"]
    sources = {e.id: e.dns for e in report.evidence if e.dns}
    grade = report.summary.quscore
    factors = [part for part in grade.factors if part.factor.startswith("DANE")]
    stream = io.StringIO()
    render_prisma_csv(report, stream)
    stream.seek(0)
    (row,) = [r for r in csv.DictReader(stream) if r["rule_id"] == "email.dane"]
    primary = sources[row["evidence_id"]]
    print(
        domain,
        finding.finding_type,
        grade.score,
        primary.name,
        primary.dnssec,
        [(part.points, sources[part.source].name) for part in factors],
    )
    assert finding.finding_type == "email.dane." + state
    assert set(finding.evidence_ids) == set(sources)
    assert primary.name == expected
    if points is None:
        return not factors and grade.score is None
    contributions = [(p.points, p.source) for p in factors]
    return grade.score == 300 + points and contributions == [(points, row["evidence_id"])]


ok = []
for case in sys.argv[1:]:
    domain = case + ".test"
    rows = mail_routes(domain, mail_resolver(domain))
    if case in {"malformed", "combined"}:
        # The DNS client rejects malformed digests on the wire. Exercise a truncated
        # delivery export by shortening the actual signed association at import time.
        target = next(r for r in rows if r.name == "_25._tcp.z." + domain)
        values = (target.values[0][:-2],) + (target.values if case == "combined" else ())
        rows = tuple(r.model_copy(update={"values": values}) if r is target else r for r in rows)
    state = {"healthy": "observed", "combined": "observed", "unknown": "unassessed"}.get(
        case, "invalid"
    )
    owner = domain if case in {"mx", "badmx"} else "_25._tcp.z." + domain
    points = {"healthy": 125, "combined": 125, "unknown": None}.get(case, 0)
    for order in (rows, rows[::-1]) if case in {"single", "mixed"} else (rows,):
        try:
            ok.append(check(domain, order, state, owner, points))
        except AssertionError:
            ok.append(False)
print(f"{sum(ok)}/{len(ok)} DANE checks passed")
raise SystemExit(0 if all(ok) else 1)
PY
