# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""AD-clear response → authenticated parent DS denial → insecure path.

An exact cut and an Opt-Out interval carry different evidence. Neither a
timeout nor absence of AD establishes a denial. All lookups share one budget.
"""

from __future__ import annotations

from datetime import UTC, datetime
from time import monotonic
from typing import TYPE_CHECKING

import dns.exception
import dns.flags
import dns.rcode
from dns.rdtypes.ANY.NSEC import NSEC
from dns.rdtypes.ANY.NSEC3 import NSEC3
from dns.rdtypes.ANY.SOA import SOA
from dns.rdtypes.util import Bitmap

from qureddy.core.dns import MAX_DS_QUERIES
from qureddy.core.dns_inventory import ParentDSProof
from qureddy.scanners.common.dns_optout import optout_parent, verified_optout_proof
from qureddy.scanners.common.dns_validator import negative_authority, validator_reply
from qureddy.scanners.common.dns_verify import dnssec_imports

if TYPE_CHECKING:
    from dns.message import QueryMessage
    from dns.name import Name
    from dns.rrset import RRset

    from qureddy.core.dns_inventory import DenialKind
    from qureddy.scanners.common.dns_resolver import LoopbackResolver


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


def _exact_denial(reply: QueryMessage) -> tuple[int, ParentDSProof] | None:
    """RFC 9077 §3 limits the lifetime of authenticated denial records."""
    soa = _parent_soa(reply)
    if soa is None or not isinstance(soa[0], SOA):
        return None
    proof = _matching_proof(reply, soa.name)
    if proof is None:
        return None
    return min(soa.ttl, soa[0].minimum, proof.ttl), ParentDSProof(
        parent_zone=soa.name.to_text(omit_final_dot=True).lower(),
        ds_owner=reply.question[0].name.to_text(omit_final_dot=True).lower(),
        kind="exact",
        observed_at=datetime.now(UTC),
    )


def _has_budget(local: LoopbackResolver) -> bool:
    """Count attempts at both stages, including queries that timed out."""
    return len(local.delegation_expiry) + len(local.dnskey_queries) < MAX_DS_QUERIES


def _proof(child: str, local: LoopbackResolver) -> tuple[int, ParentDSProof] | None:
    """Authenticate an exact denial first. A covering span needs separate verification."""
    reply = validator_reply(child, "DS", local)
    if (denial := _exact_denial(reply)) is not None:
        return denial
    parent = optout_parent(reply)
    if parent is None or not _has_budget(local):
        return None
    name = parent.to_text(omit_final_dot=True).lower()
    if not local.contains(name):
        return None
    local.dnskey_queries.append(name)
    keys = validator_reply(name, "DNSKEY", local)
    return verified_optout_proof(reply, keys)


def _insecure(child: str, local: LoopbackResolver) -> DenialKind | None:
    """Never reuse expired decisions. A failed attempt consumes its budget once."""
    now = monotonic()
    cache = local.delegation_expiry
    if child in cache:
        expiry, evidence = cache[child]
        return evidence.kind if evidence is not None and expiry > now else None
    if not _has_budget(local):
        return None
    cache[child] = now, None
    try:
        proof = _proof(child, local)
    except dns.exception.DNSException, EOFError, OSError, ValueError:
        return None
    if proof is None:
        return None
    ttl, evidence = proof
    cache[child] = now + ttl, evidence
    return evidence.kind


def saved_parent_ds_proof(owner: str, local: LoopbackResolver) -> ParentDSProof | None:
    """Export only a still-valid proof collected for the target's DS question."""
    expiry, proof = local.delegation_expiry.get(owner, (0.0, None))
    return proof if expiry > monotonic() else None


def delegation_proof(name: str, local: LoopbackResolver) -> tuple[str | None, str | None]:
    """Return either an exact child or an Opt-Out span, never an inferred zone cut."""
    child = name
    while "." in child and local.contains(child):
        if "_" not in child:
            kind = _insecure(child, local)
            if kind == "exact":
                return child, None
            if kind == "optout":
                return None, child
        child = child.partition(".")[2]
    return None, None
