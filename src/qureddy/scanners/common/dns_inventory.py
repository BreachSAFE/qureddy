# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Bound validator answer → terminal RRset metadata → redacted DNS inventory.

No extra DNS requests originate here. An attached signature describes a
publication even when a resolver cannot establish a secure delegation.
"""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

import dns.rdatatype as rr
from dns.rdtypes.ANY.RRSIG import RRSIG
from dns.rdtypes.dnskeybase import DNSKEYBase
from dns.rdtypes.dsbase import DSBase

from qureddy.core.dns_inventory import DelegationDetail, DNSInventory, DNSKeyDetail
from qureddy.core.dnssec import dnssec_algorithm, signature_detail

if TYPE_CHECKING:
    from datetime import datetime

    from dns.message import QueryMessage
    from dns.rdata import Rdata
    from dns.rrset import RRset

    from qureddy.core.dnssec import RRSIGDetail

_MAX_RECORDS = 256
_PROTOCOL = 3
# Fixed wire lengths from the DNSSEC algorithm specifications linked in IANA.
# https://www.iana.org/assignments/dns-sec-alg-numbers/
_KEY_BYTES = {12: 64, 13: 64, 14: 96, 15: 32, 16: 57, 17: 64, 18: 1312, 23: 64}
_MAX_DSA_T = 8
_SHORT_EXPONENT_MAX = 255
# RFC 8078 §4 with erratum 5049. Both signals have exactly one zero data octet.
_DELETE = {rr.CDS: b"\x00\x00\x00\x00\x00", rr.CDNSKEY: b"\x00\x00\x03\x00\x00"}


def _rsa_fields(key: bytes) -> bool:
    """RFC 3110 §2. Both integers must be present and have no leading zero."""
    length = key[0]
    start = 1
    if not length:
        start = 3
        length = int.from_bytes(key[1:start], "big")
        if length <= _SHORT_EXPONENT_MAX:
            return False
    modulus = start + length
    return modulus < len(key) and key[start] != 0 and key[modulus] != 0


def _key_shape(algorithm: int, key: bytes) -> bool:
    """Reject malformed known encodings without attempting to use a published key."""
    if not key:
        return False
    if algorithm in {1, 5, 7, 8, 10}:
        return _rsa_fields(key)
    if algorithm in {3, 6}:
        # RFC 2536 §2. T determines the lengths of P, G and Y.
        return key[0] <= _MAX_DSA_T and len(key) == 21 + 3 * (64 + key[0] * 8)
    return len(key) == _KEY_BYTES.get(algorithm, len(key))


def _key(row: Rdata, owner: bytes) -> DNSKeyDetail:
    """RFC 4034 §5.1.4 hashes the canonical owner and RDATA for DS comparison."""
    if not isinstance(row, DNSKEYBase) or row.protocol != _PROTOCOL:
        raise ValueError("invalid DNSSEC key data")
    if not _key_shape(row.algorithm, row.key):
        raise ValueError("invalid DNSSEC key encoding")
    return DNSKeyDetail(
        flags=int(row.flags),
        protocol=3,
        algorithm=int(row.algorithm),
        algorithm_name=dnssec_algorithm(row.algorithm),
        key_tag=row.key_id(),
        fingerprint_sha256=hashlib.sha256(row.key).hexdigest(),
        ds_sha256=hashlib.sha256(owner + row.to_digestable()).hexdigest(),
    )


def _delegation(row: Rdata) -> DelegationDetail:
    if not isinstance(row, DSBase):
        raise ValueError("invalid DNSSEC delegation")
    return DelegationDetail(
        key_tag=row.key_tag,
        algorithm=int(row.algorithm),
        algorithm_name=dnssec_algorithm(row.algorithm),
        digest_type=int(row.digest_type),
        digest=row.digest.hex(),
    )


def _signatures(response: QueryMessage, rows: RRset, observed: datetime) -> tuple[RRSIGDetail, ...]:
    """The chain check has accounted for all aliases. Export only terminal signatures."""
    for group in response.answer:
        if not group.full_match(rows.name, rows.rdclass, rr.RRSIG, rows.rdtype):
            continue
        if len(group) > _MAX_RECORDS:
            raise ValueError("too many attached signatures")
        return tuple(
            signature_detail(sig, observed, attached=True)
            for sig in sorted(group, key=lambda item: item.to_digestable())
            if isinstance(sig, RRSIG)
        )
    return ()


def _delete_signal(rows: RRset) -> bool:
    """A deletion marker in a mixed RRset must fail ordinary record validation."""
    return (
        len(rows) == 1
        and rows.rdtype in _DELETE
        and rows[0].to_digestable() == _DELETE[rows.rdtype]
    )


def answer_inventory(response: QueryMessage, rows: RRset, observed: datetime) -> DNSInventory:
    """Project complete sets only. A malformed member invalidates that question."""
    if not 1 <= len(rows) <= _MAX_RECORDS:
        raise ValueError("invalid DNS answer size")
    details = _signatures(response, rows, observed)
    if _delete_signal(rows):
        return DNSInventory(details=details, delete_signal=True)
    if rows.rdtype in {rr.DNSKEY, rr.CDNSKEY}:
        owner = rows.name.to_digestable()
        keys = tuple(
            _key(row, owner) for row in sorted(rows, key=lambda item: item.to_digestable())
        )
        return DNSInventory(details=details, keys=keys)
    if rows.rdtype in {rr.DS, rr.CDS}:
        records = sorted(rows, key=lambda item: item.to_digestable())
        return DNSInventory(details=details, delegations=tuple(map(_delegation, records)))
    return DNSInventory(details=details)
