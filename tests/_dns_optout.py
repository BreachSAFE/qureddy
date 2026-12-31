# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One ephemeral DNSSEC authority for local wire replay and live DNS over TLS."""

from __future__ import annotations

from collections.abc import Callable

import dns.flags
import dns.message
import dns.name
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

from qureddy.scanners.common.dns_verify import dnssec_imports

with dnssec_imports():
    import dns.dnssec

_PARENT = dns.name.from_text("example.")
CHILD = "mail.example"


def _denial(case: str) -> tuple[dns.rrset.RRset, ...]:
    """The two-owner ring wraps from ns.example to the apex across mail.example."""
    apex = dns.dnssec.nsec3_hash(_PARENT, None, 0, 1)
    ns = dns.dnssec.nsec3_hash("ns.example.", None, 0, 1)
    child = dns.dnssec.nsec3_hash(f"{CHILD}.", None, 0, 1)
    assert apex < ns < child
    soa = dns.rrset.from_text(
        _PARENT, 60, "IN", "SOA", "ns.example. hostmaster.example. 1 60 30 600 60"
    )
    closest = dns.rrset.from_text(
        f"{apex}.example.", 60, "IN", "NSEC3", f"1 0 0 - {ns} NS SOA RRSIG DNSKEY NSEC3PARAM"
    )
    flag = 0 if case == "no-optout" else 1
    # The next owner is explicitly outside the denial interval (RFC 5155 §3.1.7).
    end = child if case == "next-owner" else apex
    span = dns.rrset.from_text(f"{ns}.example.", 60, "IN", "NSEC3", f"1 {flag} 0 - {end} A RRSIG")
    if case == "missing-closest":
        return soa, span
    return soa, closest, span


def _signed_parent(case: str) -> tuple[dns.rrset.RRset, list[dns.rrset.RRset]]:
    """Sign online using fresh parent material and optionally withhold its authentic key."""
    private = ec.generate_private_key(ec.SECP256R1())
    key = dns.dnssec.make_dnskey(private.public_key(), "ECDSAP256SHA256", flags=257)
    authority: list[dns.rrset.RRset] = []
    rows = _denial(case)
    for records in rows:
        signing = private
        if case == "wrong-span-signature" and records is rows[-1]:
            signing = ec.generate_private_key(ec.SECP256R1())
        signature = dns.dnssec.sign(records, signing, _PARENT, key, lifetime=600)
        authority.extend((records, dns.rrset.from_rdata(records.name, 60, signature)))
    if case == "wrong-key":
        other = ec.generate_private_key(ec.SECP256R1())
        key = dns.dnssec.make_dnskey(other.public_key(), "ECDSAP256SHA256", flags=257)
    return dns.rrset.from_rdata(_PARENT, 60, key), authority


def signed_responder(
    case: str, questions: list[str]
) -> Callable[[dns.message.Message], dns.message.Message]:
    """Sign once per transaction so repeated queries see the same parent key."""
    dnskey, authority = _signed_parent(case)

    def reply(request: dns.message.Message) -> dns.message.Message:
        (question,) = request.question
        questions.append(question.to_text())
        response = dns.message.make_response(request, recursion_available=True)
        if question.rdtype == dns.rdatatype.DS:
            response.authority.extend(authority)
        elif question.rdtype == dns.rdatatype.DNSKEY:
            response.answer.append(dnskey)
            if case != "untrusted-key":
                response.flags |= dns.flags.AD
        else:
            answer = dns.rrset.from_text(question.name, 60, "IN", "TXT", '"v=spf1 -all"')
            response.answer.append(answer)
        return response

    return reply
