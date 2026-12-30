# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One explicit loopback validator → authenticated DNS reply, no resolver fallback.

The operator delegates the chain decision to this resolver (RFC 4033 §7).
Its AD assertion never becomes a claim of local signature verification.
"""

from __future__ import annotations

import ssl
from typing import TYPE_CHECKING

import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype
from dns.rdtypes.ANY.RRSIG import RRSIG

if TYPE_CHECKING:
    from dns.name import Name
    from dns.rrset import RRset

    from qureddy.scanners.common.dns_resolver import LoopbackResolver


def validator_tls(*, certificate: str | None = None) -> ssl.SSLContext:
    """Trust only the ephemeral certificate when supplied, otherwise use the runtime CA store."""
    context = ssl.create_default_context(cadata=certificate)
    context.hostname_checks_common_name = False
    context.set_alpn_protocols(["dot"])
    return context


def validator_reply(
    name: str, kind: str, local: LoopbackResolver, *, signatures: bool = False
) -> dns.message.QueryMessage:
    """Bind the DNS answer to an authenticated resolver, TLS identity and original question."""
    if not local.validator_name or not local.contains(name):
        raise ValueError("invalid validating resolver scope")
    # RFC 6840 §5.7 requests authenticated data. CD stays clear for validation.
    question = dns.message.make_query(
        f"{name}.",
        kind,
        use_edns=0,
        flags=dns.flags.RD | dns.flags.AD,
        want_dnssec=signatures or kind == "DS",
    )
    response = dns.query.tls(
        question,
        "127.0.0.1",
        port=local.port,
        server_hostname=local.validator_name,
        ssl_context=local.validator_context or validator_tls(),
        timeout=1.5,
    )
    return _bound_reply(question, response)


def _bound_reply(
    question: dns.message.QueryMessage, response: dns.message.Message
) -> dns.message.QueryMessage:
    """Require the original question even for error replies without an answer."""
    if not isinstance(response, dns.message.QueryMessage) or not question.is_response(response):
        raise ValueError("unexpected validating resolver response")
    if response.question != question.question or response.flags & (dns.flags.TC | dns.flags.CD):
        raise ValueError("incomplete or mismatched validating resolver response")
    return response


def _denial_scope(response: dns.message.QueryMessage, owner: Name, zone: Name) -> bool:
    """RFC 4035 §3.1.4.1 requires the parent for DS. The SOA proves its own apex exists."""
    if owner != zone:
        return owner.is_subdomain(zone)
    return (
        response.question[0].rdtype != dns.rdatatype.DS and response.rcode() != dns.rcode.NXDOMAIN
    )


def negative_authority(
    response: dns.message.QueryMessage, *, terminal: Name | None = None
) -> RRset | None:
    """The SOA must cover the last name after alias expansion (RFC 2308 §§1-3)."""
    question = response.question[0]
    owner = question.name if terminal is None else terminal
    authorities = [row for row in response.authority if row.rdtype == dns.rdatatype.SOA]
    if len(authorities) != 1:
        return None
    soa = authorities[0]
    if soa.rdclass != question.rdclass or len(soa) != 1:
        return None
    return soa if _denial_scope(response, owner, soa.name) else None


def _policy_aliases(chain: dns.message.ChainingResult, local: LoopbackResolver) -> bool:
    """In-scope aliases only (RFC 8461 §3.1 and RFC 8659 §3). Never follow new targets."""
    for link in chain.cnames:
        if len(link) != 1 or not local.contains(link.name.to_text(omit_final_dot=True).lower()):
            return False
    return local.contains(chain.canonical_name.to_text(omit_final_dot=True).lower())


def _signer_matches(row: RRset, sig: RRSIG) -> bool:
    """RFC 4035 §5.3.1. The signer encloses the owner even for an expanded wildcard."""
    signer: Name = sig.signer
    if not row.name.is_subdomain(signer):
        return False
    if not len(signer) - 1 <= sig.labels < len(row.name):
        return False
    at_apex = bool(signer == row.name)
    if row.covers == dns.rdatatype.DS:
        return not at_apex
    if row.covers == dns.rdatatype.DNSKEY:
        return at_apex
    return True


def _attached(row: RRset) -> bool:
    """Require a nonempty signature set covering exactly one type at this owner."""
    return bool(row) and all(
        isinstance(sig, RRSIG) and sig.type_covered == row.covers and _signer_matches(row, sig)
        for sig in row
    )


def _complete_data(
    response: dns.message.QueryMessage, chain: dns.message.ChainingResult, *, signatures: bool
) -> bool:
    """Account for every answer RRset once, including signatures on intermediate CNAMEs."""
    path = [*chain.cnames]
    if chain.answer is not None:
        path.append(chain.answer)
    expected = set(map(id, path))
    covered = {(row.name, row.rdclass, row.rdtype) for row in path} if signatures else set()
    for row in response.answer:
        if id(row) in expected:
            expected.remove(id(row))
            continue
        identity = row.name, row.rdclass, row.covers
        if row.rdtype != dns.rdatatype.RRSIG or identity not in covered or not _attached(row):
            return False
        covered.remove(identity)
    return not expected


def _complete_chain(
    response: dns.message.QueryMessage, chain: dns.message.ChainingResult, local: LoopbackResolver
) -> bool:
    """Require a single, bounded path to an answer or an authoritative denial."""
    if not _complete_data(response, chain, signatures=local.inventory_owner is not None):
        return False
    if chain.cnames:
        # RFC 7672 §2.2.3 permits a shared TLSA RRset. Keep the original MX owner.
        allowed = {dns.rdatatype.TXT, dns.rdatatype.CAA, dns.rdatatype.TLSA}
        if response.question[0].rdtype not in allowed or not _policy_aliases(chain, local):
            return False
    return (
        chain.answer is not None
        or negative_authority(response, terminal=chain.canonical_name) is not None
    )


def validator_answer(
    response: dns.message.QueryMessage, local: LoopbackResolver
) -> dns.message.ChainingResult | None:
    """Use dnspython's bounded chain and minimum TTL. Reject incomplete or unrelated data."""
    if response.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
        return None
    if not response.flags & dns.flags.RA:
        return None
    chain = response.resolve_chaining()
    return chain if _complete_chain(response, chain, local) else None
