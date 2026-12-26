# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""AD-clear response → authenticated parent DS denial → unsigned delegation.

The same operator-selected validator authenticates the denial. Never treat a
timeout, unsigned negative answer or absence of the AD bit as a zone cut.
"""

from __future__ import annotations

from time import monotonic
from typing import TYPE_CHECKING

import dns.exception
import dns.flags
import dns.rcode
from dns.rdtypes.ANY.NSEC import NSEC
from dns.rdtypes.ANY.NSEC3 import NSEC3
from dns.rdtypes.ANY.SOA import SOA
from dns.rdtypes.util import Bitmap

from qureddy.scanners.common.dns_validator import negative_authority, validator_reply
from qureddy.scanners.common.dns_verify import dnssec_imports

if TYPE_CHECKING:
    from dns.message import QueryMessage
    from dns.name import Name
    from dns.rrset import RRset

    from qureddy.scanners.common.dns_resolver import LoopbackResolver

# Bound extra work across policy, MX, hosted mail and selector lookups in one scan.
_MAX_DS_QUERIES = 8


def _exact_nsec3(child: Name, parent: Name, owner: Name, row: NSEC3) -> bool:
    """Only exact, zero-iteration NSEC3 matches. No interval inference (RFC 9276 §3)."""
    if row.iterations or row.algorithm != 1 or row.flags not in {0, 1}:
        return False
    with dnssec_imports():
        from dns.dnssec import nsec3_hash  # noqa: PLC0415

    digest = nsec3_hash(child, row.salt, row.iterations, row.algorithm)
    expected = (digest.lower().encode("ascii"), *parent.canonicalize().labels)
    return owner.canonicalize().labels == expected


def _delegation(row: RRset, child: Name, parent: Name) -> bool:
    """RFC 6840 §4.4 requires NS and forbids DS and SOA at the exact cut."""
    if len(row) != 1:
        return False
    item = row[0]
    if isinstance(item, NSEC):
        exact = row.name == child
    elif isinstance(item, NSEC3):
        exact = _exact_nsec3(child, parent, row.name, item)
    else:
        return False
    types = set(Bitmap(item.windows).to_text().split())
    return exact and "NS" in types and not types.intersection({"DS", "SOA", "CNAME"})


def _parent_soa(reply: QueryMessage) -> RRset | None:
    """Require a direct, authenticated DS NODATA answer from the enclosing parent."""
    if reply.answer or reply.rcode() != dns.rcode.NOERROR:
        return None
    flags = dns.flags.AD | dns.flags.RA
    if reply.flags & flags != flags:
        return None
    soa = negative_authority(reply)
    if soa is None or soa.name == reply.question[0].name:
        return None
    return soa


def _matching_proof(reply: QueryMessage, parent: Name) -> RRset | None:
    """Ambiguous proofs do not establish an unsigned cut."""
    question = reply.question[0]
    proofs = [
        row
        for row in reply.authority
        if row.rdclass == question.rdclass and _delegation(row, question.name, parent)
    ]
    return proofs[0] if len(proofs) == 1 else None


def _denial_ttl(reply: QueryMessage) -> int | None:
    """RFC 9077 §3 limits the lifetime of authenticated denial records."""
    soa = _parent_soa(reply)
    if soa is None or not isinstance(soa[0], SOA):
        return None
    proof = _matching_proof(reply, soa.name)
    return min(soa.ttl, soa[0].minimum, proof.ttl) if proof is not None else None


def _unsigned(child: str, local: LoopbackResolver) -> bool:
    """A failed ancillary check leaves the original record available but unclassified."""
    now = monotonic()
    cache = local.delegation_expiry
    if child in cache:
        return cache[child] > now
    if len(cache) >= _MAX_DS_QUERIES:
        return False
    cache[child] = now
    try:
        ttl = _denial_ttl(validator_reply(child, "DS", local))
    except dns.exception.DNSException, EOFError, OSError, ValueError:
        return False
    if ttl is None:
        return False
    cache[child] = now + ttl
    return True


def unsigned_delegation(name: str, local: LoopbackResolver) -> str | None:
    """Only check enclosing host names, never service labels or a zone outside the lab."""
    child = name
    while "." in child and local.contains(child):
        if "_" not in child and _unsigned(child, local):
            return child
        child = child.partition(".")[2]
    return None
