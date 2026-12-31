# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DS NODATA → closest parent + Opt-Out span → verify signatures → proof lifetime.

RFC 5155 §§8.6 and 9.2 require a covering proof and a clear AD bit. The
configured TLS resolver authenticates the parent DNSKEY separately. A valid
proof rules out a secure delegation, without proving the child exists.
"""

from __future__ import annotations

from base64 import b32hexdecode
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import dns.exception
import dns.flags
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype as rr
from dns.rdtypes.ANY.NSEC3 import NSEC3
from dns.rdtypes.ANY.RRSIG import RRSIG
from dns.rdtypes.ANY.SOA import SOA
from dns.rdtypes.util import Bitmap

from qureddy.core.dns_inventory import ParentDSProof, ProofSigner
from qureddy.scanners.common.dns_validator import negative_authority
from qureddy.scanners.common.dns_verify import dnssec_imports, verify_signature

if TYPE_CHECKING:
    from dns.message import QueryMessage
    from dns.name import Name
    from dns.rrset import RRset


# RFC 5155 §3.1.1 specifies hash algorithm 1 and its 160-bit digest.
_SHA1_BYTES = 20
_SHA1_LABEL_BYTES = 32  # Unpadded base32hex, five bits per symbol.
_MIN_CHILD_LABELS = 3  # Child, parent and root.


def _complete(reply: QueryMessage, kind: rr.RdataType) -> bool:
    """Only the configured validator's complete recursive replies are eligible."""
    flags = dns.flags.QR | dns.flags.RA | dns.flags.CD | dns.flags.TC
    if reply.flags & flags != dns.flags.QR | dns.flags.RA:
        return False
    if (reply.rcode(), reply.opcode()) != (dns.rcode.NOERROR, dns.opcode.QUERY):
        return False
    if len(reply.question) != 1:
        return False
    question = reply.question[0]
    return (question.rdclass, question.rdtype) == (dns.rdataclass.IN, kind)


def _owner_digest(owner: Name, parent: Name) -> bytes:
    """Require exactly one base32hex label before the parent, including its root."""
    if len(owner) != len(parent) + 1 or owner.parent() != parent:
        raise ValueError("NSEC3 owner outside the immediate parent")
    label = owner.labels[0]
    if len(label) != _SHA1_LABEL_BYTES:
        raise ValueError("invalid NSEC3 owner hash length")
    return b32hexdecode(label.upper())


def _parameters(row: RRset) -> NSEC3:
    """Bound the proof to one supported NSEC3 chain (RFC 9276 §3)."""
    (item,) = row
    if row.rdclass != dns.rdataclass.IN or not isinstance(item, NSEC3):
        raise ValueError("expected one IN NSEC3 record")
    if (item.algorithm, item.iterations, len(item.next)) != (1, 0, _SHA1_BYTES):
        raise ValueError("unsupported NSEC3 parameters")
    if item.flags not in {0, 1}:
        raise ValueError("unknown NSEC3 flags")
    return item


def _covers(start: bytes, end: bytes, child: bytes) -> bool:
    """Exclude both endpoints. A one-owner chain wraps to its own digest."""
    if start < end:
        return start < child < end
    return child > start or child < end


def _members(rows: tuple[RRset, ...], parent: Name) -> dict[bytes, NSEC3]:
    """Reject mixed salt, ambiguous owners and incorrectly encoded hash labels."""
    members: dict[bytes, NSEC3] = {}
    for row in rows:
        digest = _owner_digest(row.name, parent)
        if digest in members:
            raise ValueError("ambiguous NSEC3 owner")
        members[digest] = _parameters(row)
    return members


def _span(rows: tuple[RRset, ...], child: Name, parent: Name) -> bool:
    """The closest encloser must be the parent apex (RFC 5155 §§8.3 and 8.6)."""
    members = _members(rows, parent)
    (salt,) = {item.salt for item in members.values()}
    with dnssec_imports():
        from dns.dnssec import nsec3_hash  # noqa: PLC0415 -- optional DNSSEC backend

    apex = b32hexdecode(nsec3_hash(parent, salt, 0, 1))
    target = b32hexdecode(nsec3_hash(child, salt, 0, 1))
    if apex not in members or target in members:
        return False
    types = set(Bitmap(members[apex].windows).to_text().split())
    if "SOA" not in types or types.intersection({"DNAME", "CNAME"}):
        return False
    return _unique_cover(members, target)


def _unique_cover(members: dict[bytes, NSEC3], target: bytes) -> bool:
    """Reject overlapping intervals and contradictory successor information."""
    covers = []
    for owner, item in members.items():
        if target == item.next or any(_covers(owner, item.next, other) for other in members):
            return False
        if _covers(owner, item.next, target):
            covers.append(item.flags)
    return covers == [1]


def _parent_soa(reply: QueryMessage) -> RRset | None:
    """An Opt-Out denial leaves AD clear and has an SOA for the immediate parent."""
    if not _complete(reply, rr.DS) or reply.answer or reply.flags & dns.flags.AD:
        return None
    child = reply.question[0].name
    if len(child) < _MIN_CHILD_LABELS:
        return None
    soa = negative_authority(reply)
    if soa is None or soa.name != child.parent():
        return None
    return soa


def _proof(reply: QueryMessage) -> tuple[RRset, ...]:
    """Require both signed proof roles. A single NSEC3 RRset can fulfill both."""
    soa = _parent_soa(reply)
    if soa is None:
        return ()
    rows = tuple(row for row in reply.authority if row.rdtype == rr.NSEC3)
    if len(rows) not in {1, 2} or not _span(rows, reply.question[0].name, soa.name):
        return ()
    return (soa, *rows)


def _signatures(reply: QueryMessage, row: RRset) -> RRset:
    """Bind a single signature set to the same name, class and RR type."""
    (signatures,) = (
        entry
        for entry in reply.authority
        if entry.full_match(row.name, row.rdclass, rr.RRSIG, row.rdtype)
    )
    return signatures


def optout_parent(reply: QueryMessage) -> Name | None:
    """Return the only eligible parent before spending a DNSKEY lookup."""
    try:
        proof = _proof(reply)
        if proof and all(_signatures(reply, row) for row in proof):
            return proof[0].name
    except ImportError, ValueError, dns.exception.DNSException:
        return None
    return None


def _parent_keys(keys: QueryMessage, parent: Name) -> RRset | None:
    """Require a direct authenticated DNSKEY answer over the same trusted channel."""
    if not _complete(keys, rr.DNSKEY) or not keys.flags & dns.flags.AD:
        return None
    if keys.question[0].name != parent:
        return None
    (answers,) = (row for row in keys.answer if row.rdtype != rr.RRSIG)
    return answers if answers.full_match(parent, dns.rdataclass.IN, rr.DNSKEY, rr.NONE) else None


def _verified(row: RRset, sig: RRSIG, keys: RRset, now: datetime) -> bool:
    """A key rollover can leave another supported signature on the same RRset."""
    from cryptography.exceptions import UnsupportedAlgorithm  # noqa: PLC0415 -- optional backend

    try:
        return verify_signature(row, sig, keys, now) == "secure"
    except dns.exception.UnsupportedAlgorithm, UnsupportedAlgorithm:
        return False


def _signed_proof(
    row: RRset, signatures: RRset, keys: RRset, now: datetime
) -> tuple[int, ProofSigner] | None:
    """Use only a verified signature's remaining lifetime (RFC 4035 §5.3.3)."""
    for sig in signatures:
        if not isinstance(sig, RRSIG) or sig.signer != keys.name:
            continue
        if _verified(row, sig, keys, now):
            remaining = sig.expiration - int(now.timestamp())
            ttl = min(row.ttl, signatures.ttl, sig.original_ttl, remaining)
            return ttl, ProofSigner(
                covers="SOA" if row.rdtype == rr.SOA else "NSEC3",
                algorithm=int(sig.algorithm),
                key_tag=sig.key_tag,
            )
    return None


def verified_optout_proof(
    reply: QueryMessage, keys: QueryMessage
) -> tuple[int, ParentDSProof] | None:
    """Check every proof RRset using one instant and cap reuse by the shortest TTL."""
    try:
        proof = _proof(reply)
        if not proof or not isinstance(proof[0][0], SOA):
            return None
        parent_keys = _parent_keys(keys, proof[0].name)
        if not parent_keys:
            return None
        now = datetime.now(UTC)
        ttl = min(parent_keys.ttl, proof[0][0].minimum)
        signers = []
        for row in proof:
            signed = _signed_proof(row, _signatures(reply, row), parent_keys, now)
            if signed is None:
                return None
            limit, signer = signed
            ttl = min(ttl, limit)
            signers.append(signer)
    except ImportError, ValueError, dns.exception.DNSException:
        return None
    return ttl, ParentDSProof(
        parent_zone=parent_keys.name.to_text(omit_final_dot=True).lower(),
        ds_owner=reply.question[0].name.to_text(omit_final_dot=True).lower(),
        kind="optout",
        observed_at=now,
        signers=tuple(signers),
    )
