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

if TYPE_CHECKING:
    from dns.rrset import RRset

    from qureddy.scanners.common.dns_resolver import LoopbackResolver


def _tls_context() -> ssl.SSLContext:
    """Use the runtime CA store and require a matching DNS subject alternative name."""
    context = ssl.create_default_context()
    context.hostname_checks_common_name = False
    context.set_alpn_protocols(["dot"])
    return context


def validator_reply(name: str, kind: str, local: LoopbackResolver) -> dns.message.QueryMessage:
    """Bind the DNS answer to an authenticated resolver, TLS identity and original question."""
    if not local.validator_name or not local.contains(name):
        raise ValueError("invalid validating resolver scope")
    # RFC 6840 §5.7 requests authenticated data. CD stays clear for validation.
    question = dns.message.make_query(
        f"{name}.", kind, use_edns=0, flags=dns.flags.RD | dns.flags.AD, want_dnssec=kind == "DS"
    )
    response = dns.query.tls(
        question,
        "127.0.0.1",
        port=local.port,
        server_hostname=local.validator_name,
        ssl_context=_tls_context(),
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


def negative_authority(response: dns.message.QueryMessage) -> RRset | None:
    """Require one enclosing SOA for a negative answer (RFC 2308 §§2, 3)."""
    owner = response.question[0]
    authorities = [row for row in response.authority if row.rdtype == dns.rdatatype.SOA]
    if len(authorities) != 1:
        return None
    soa = authorities[0]
    if soa.rdclass != owner.rdclass or len(soa) != 1 or not owner.name.is_subdomain(soa.name):
        return None
    # An apex can lack an MX record, but its own SOA establishes that the name exists.
    if response.rcode() == dns.rcode.NXDOMAIN and owner.name == soa.name:
        return None
    return soa


def _policy_aliases(chain: dns.message.ChainingResult, local: LoopbackResolver) -> bool:
    """In-scope aliases only (RFC 8461 §3.1 and RFC 8659 §3). Never follow new targets."""
    for link in chain.cnames:
        if len(link) != 1 or not local.contains(link.name.to_text(omit_final_dot=True).lower()):
            return False
    return local.contains(chain.canonical_name.to_text(omit_final_dot=True).lower())


def _positive_chain(
    response: dns.message.QueryMessage, chain: dns.message.ChainingResult, local: LoopbackResolver
) -> bool:
    """Require a unique path from the original question to exactly one terminal RRset."""
    if not chain.answer or len(response.answer) != len(chain.cnames) + 1:
        return False
    if not chain.cnames:
        return True
    return response.question[0].rdtype in {
        dns.rdatatype.TXT,
        dns.rdatatype.CAA,
    } and _policy_aliases(chain, local)


def validator_answer(
    response: dns.message.QueryMessage, local: LoopbackResolver
) -> dns.message.ChainingResult | None:
    """Use dnspython's bounded chain and minimum TTL. Reject incomplete or unrelated data."""
    if response.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
        return None
    if not response.flags & dns.flags.RA:
        return None
    chain = response.resolve_chaining()
    if not response.answer:
        return chain if negative_authority(response) is not None else None
    return chain if _positive_chain(response, chain, local) else None
