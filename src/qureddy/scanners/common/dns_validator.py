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


def direct_response(response: dns.message.QueryMessage) -> bool:
    """A redirect or ambiguous empty reply cannot establish a mail route for this owner."""
    if response.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
        return False
    if not response.flags & dns.flags.RA:
        return False
    if not response.answer:
        return negative_authority(response) is not None
    return _direct_answer(response)


def _direct_answer(response: dns.message.QueryMessage) -> bool:
    """An AD query without DO requests the verdict only. Accept a single direct answer."""
    owner = response.question[0]
    return (
        response.rcode() == dns.rcode.NOERROR
        and len(response.answer) == 1
        and response.answer[0].full_match(
            owner.name, owner.rdclass, owner.rdtype, dns.rdatatype.NONE
        )
        and bool(response.answer[0])
    )
