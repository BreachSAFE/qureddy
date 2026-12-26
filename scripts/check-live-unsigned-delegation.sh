#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Issue 1859. Validate a real unsigned mail delegation through a private DoT resolver.
set -euo pipefail
source "$(dirname "$0")/mail-trust-lib.sh"

sign_parent() {
    python - "$lab/signer" "$zone" <<'PY'
import sys
from pathlib import Path

import dns.zone
from cryptography.hazmat.primitives.asymmetric import ec
from qureddy.scanners.common.dns_verify import dnssec_imports

with dnssec_imports():
    import dns.dnssec

root = Path(sys.argv[1])
parent = dns.zone.from_text(f"""
test. 60 IN SOA ns.test. hostmaster.test. 1 60 30 3600 60
test. 60 IN NS ns.test.
ns.test. 60 IN A 127.0.0.1
{sys.argv[2]}. 60 IN NS ns.test.
""", origin="test.", relativize=False)
private = ec.generate_private_key(ec.SECP256R1())
key = dns.dnssec.make_dnskey(private.public_key(), "ECDSAP256SHA256", flags=257)
dns.dnssec.sign_zone(parent, keys=[(private, key)], lifetime=3600)
parent.to_file(str(root / "parent.zone"), relativize=False)
(root / "parent.key").write_text(f"test. 60 IN DNSKEY {key}\n")
PY
}

# The live server uses test. as its SOA. The new delegation needs its own child SOA.
# Copy only the actual mail TXT and require the current implicit MX and absent TLSA.
copy_mail_data() {
    python - "$lab/signer/child.zone" "$zone" <<'PY'
import sys

import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype as rr
import dns.zone

owner = dns.name.from_text(sys.argv[2])
child = dns.zone.from_text(f"""
{owner} 60 IN SOA ns.test. hostmaster.test. 1 60 30 3600 60
{owner} 60 IN NS ns.test.
""", origin=owner, relativize=False)
for kind in (rr.TXT, rr.MX, rr.TLSA):
    name = dns.name.from_text("_25._tcp", origin=owner) if kind == rr.TLSA else owner
    answer = dns.query.udp(dns.message.make_query(name, kind), "127.0.0.1", port=15553, timeout=2)
    expected = dns.rcode.NXDOMAIN if kind == rr.TLSA else dns.rcode.NOERROR
    if not answer.flags & dns.flags.AA or answer.flags & dns.flags.TC or answer.rcode() != expected:
        raise SystemExit(f"Unexpected live mail DNS response for {kind.name}")
    if kind == rr.TXT:
        records, = answer.answer
        if records.name != owner or records.rdtype != kind or not records:
            raise SystemExit("Expected live apex TXT records")
        child.replace_rdataset(owner, records)
    elif answer.answer or not any(r.rdtype == rr.SOA for r in answer.authority):
        raise SystemExit(f"Expected live {kind.name} denial with SOA")
child.to_file(sys.argv[1], relativize=False)
PY
}

launch_authorities() {
    cat > "$lab/signer/Corefile" <<EOF
test.:10553 {
    file /signer/parent.zone test.
}
$zone.:10554 {
    file /signer/child.zone $zone.
}
EOF
    launch_signer
    child_stub="stub-zone:
    name: \"$zone.\"
    stub-addr: 127.0.0.1@$pin_port
    stub-first: no"
}

check_proof() {
    python - "$tls_port" "$lab/ca.pem" "$zone" "$1" <<'PY'
import ssl
import sys

from dns import flags, message, name, query as transport, rcode, rdatatype as rr

owner = name.from_text(sys.argv[3])
trusted = sys.argv[4] == "insecure"
ctx = ssl.create_default_context(cafile=sys.argv[2])
ctx.hostname_checks_common_name = False
ctx.set_alpn_protocols(["dot"])
for kind in (rr.DS, rr.TXT, rr.MX):
    query = message.make_query(owner, kind, want_dnssec=kind == rr.DS,
                               use_edns=0, flags=flags.RD | flags.AD)
    reply = transport.tls(query, "127.0.0.1", port=int(sys.argv[1]), timeout=3,
                          server_hostname="resolver.qureddy.test", ssl_context=ctx)
    ad = bool(reply.flags & flags.AD)
    print(kind.name, rcode.to_text(reply.rcode()), "AD", ad)
    if not reply.flags & flags.RA or reply.flags & (flags.CD | flags.TC):
        raise SystemExit("Incomplete validator response")
    if reply.rcode() != rcode.NOERROR or ad != (trusted and kind == rr.DS):
        raise SystemExit("Unexpected return code or authentication state")
    if kind == rr.DS:
        # RFC 6840 §4.4 requires the exact cut with NS present and DS and SOA absent.
        nsec, = [n for r in reply.authority if r.name == owner and r.rdtype == rr.NSEC for n in r]
        bitmap = set(nsec.to_text().split()[1:])
        if reply.answer or "NS" not in bitmap or bitmap.intersection({"DS", "SOA", "CNAME"}):
            raise SystemExit("Expected exact NSEC for a delegation without DS")
        print("Exact NSEC at", owner, "NS present, SOA and DS absent")
    if kind == rr.TXT and not any(r.rdtype == rr.TXT and r.name == owner for r in reply.answer):
        raise SystemExit("Missing live apex TXT answer")
    soa = any(r.rdtype == rr.SOA and r.name == owner for r in reply.authority)
    if kind == rr.MX and (reply.answer or not soa):
        raise SystemExit("Incomplete negative MX answer at delegated owner")
PY
}

check_report() {
    local verdict=$1
    "$cli" scan dns "$zone" --format json </dev/null > "$lab/$verdict"
    jq -er --arg verdict "$verdict" --arg name "$zone" '
        [.evidence[].dns | select(.)] as $rows |
        [$rows[] | select(.name==$name and (.rrtype|IN("TXT","MX")))] as $apex |
        [.evidence[] | select(.dns.rrtype=="MX") | .id] as $mx |
        [.summary.quscore.factors[] | select(.category=="dane")] as $dane |
        (if all($rows[]; .dnssec=="insecure") then "complete" else "partial" end) as $coverage |
        ([$rows[] | select(.dnssec=="indeterminate")] | length) as $pending |
        if ([$rows[].ds_queries[]?]==[$name]) and .scan.total_attempts==(($rows|length)+1) and
            ($apex|length)==2 and
            (if $verdict=="insecure" then
                [$dane[].source]==$mx and [$dane[].points]==[0]
             else ($dane|length)==0 and .summary.quscore.score==null end) and
            any($apex[]; .rrtype=="TXT" and .status=="answer" and (.rrset_sha256|test("^[0-9a-f]{64}$"))) and
            any($apex[]; .rrtype=="MX" and .status=="nodata" and .rrset_sha256==null) and
            all($apex[]; .source=="loopback-validating-resolver" and .dnssec==$verdict and
                .unsigned_delegation==(if $verdict=="insecure" then $name else null end)) and
            all($rows[]; (.dnssec|IN("indeterminate",$verdict)) and .status!="error" and
                .unsigned_delegation==(if .dnssec=="insecure" then $name else null end)) and
            any(.coverage[]; .scope=="Validating resolver" and .state==$coverage and
                (.reason | contains("DS lookups: 1.") and contains("Unresolved replies: \($pending)."))) and
            any(.coverage[]; .scope=="Local chain validation" and .state=="not_run")
        then "TXT answer and MX NODATA \($verdict), validating resolver coverage \($coverage)"
        else error("Delegation verdict, provenance or coverage mismatch") end' "$lab/$verdict"
}

check_email() {
    "$cli" scan email "$zone" --format json </dev/null | jq -er --arg name "$zone" '
        [.evidence[] | select(.dns)] as $rows |
        [$rows[] | select(.dns.rrtype=="MX" and .dns.dnssec=="insecure") | .id] as $mx |
        [.summary.quscore.factors[] | select(.factor|startswith("DANE"))] as $factors |
        if ($mx|length)==1 and [$factors[].source]==$mx and [$factors[].points]==[0]
            and any(.coverage[]; .scope=="Validating resolver" and (.reason | contains("DS lookups: 1.")))
            and [$rows[].dns.ds_queries[]?]==[$name] and .scan.total_attempts==(($rows|length)+1)
        then "PASS · insecure MX cited for zero DANE points, one DS query across email records"
        else error("Wrong DANE source, credit or lookup count") end'
}

case ${1:-} in
    ""|--proof-only) ;;
    *) echo "Usage: $0 [--proof-only]" >&2; exit 2 ;;
esac
# The control trusts only an unrelated namespace. The two authorities stay identical.
make_dns_keys example
make_tls_keys
sign_parent
copy_mail_data
launch_authorities
export XDG_CONFIG_HOME="$lab" SSL_CERT_FILE="$lab/ca.pem"
use_validator resolver.qureddy.test
start_validator signer/zone.key
check_proof indeterminate
if [[ ${1:-} != --proof-only ]]; then check_report indeterminate; fi
start_validator signer/parent.key
check_proof insecure
if [[ ${1:-} == --proof-only ]]; then exit 0; fi
check_report insecure
check_email
jq -ers '
    def txt: [.evidence[].dns | select(.rrtype=="TXT") | [.name,.rrset_sha256]] | sort;
    if (.[0]|txt) == (.[1]|txt) then "Live TXT RRset digest unchanged"
    else error("Mail TXT digest changed with resolver trust") end' "$lab/indeterminate" "$lab/insecure"
