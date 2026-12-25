# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved DNSSEC RDATA → typed, public metadata. No keys or signatures leave the parser.

A matching key tag or a time window that includes the observation cannot
establish whether a signature or a chain has been validated.
"""

from __future__ import annotations

from datetime import UTC, datetime
from math import floor
from typing import TYPE_CHECKING, Annotated, Literal

import dns.exception
import dns.name
import dns.rdata
import dns.rdatatype
from dns.rdtypes.ANY.DNSKEY import DNSKEY
from dns.rdtypes.ANY.DS import DS
from dns.rdtypes.ANY.RRSIG import RRSIG
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord

# IANA dns-sec-alg-numbers and ds-rr-types. Use registry mnemonics even for
# allocations newer than the pinned dnspython enums. Unknown IDs stay numeric.
_ALGORITHMS = {
    1: "RSAMD5",
    2: "DH",
    3: "DSA",
    5: "RSASHA1",
    6: "DSA-NSEC3-SHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    12: "ECC-GOST",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
    17: "SM2SM3",
    18: "MLDSA44",
    19: "MTLMLDSA44",
    23: "ECC-GOST12",
    252: "INDIRECT",
    253: "PRIVATEDNS",
    254: "PRIVATEOID",
}
_DIGESTS = {
    1: ("SHA-1", 20),
    2: ("SHA-256", 32),
    3: ("GOST R 34.11-94", 32),
    4: ("SHA-384", 48),
    5: ("GOST R 34.11-2012", 32),
    6: ("SM3", 32),
}
# Public encoding bytes and key size. ML-DSA uses a parameter set, not a bit strength.
_FIXED_KEYS: dict[int, tuple[int, int | None]] = {
    12: (64, 256),
    13: (64, 256),
    14: (96, 384),
    15: (32, 256),
    16: (57, 448),
    17: (64, 256),
    18: (1312, None),
    19: (1312, None),
    23: (64, 256),
}
_SIGNATURE_BYTES = {12: 64, 13: 64, 14: 96, 15: 64, 16: 114, 17: 64, 18: 2420, 23: 64}
_SERIAL_HALF = 1 << 31
_PROTOCOL = 3
_MAX_SHORT_EXPONENT = 255
_RSA = {1, 5, 7, 8, 10}
type _Window = Literal["before_inception", "within_window", "expired", "indeterminate"]


class _Detail(BaseModel):
    """Keep replayed registry labels bound to the numeric wire identifiers."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    algorithm: int = Field(strict=True, ge=1, le=255)
    algorithm_name: str
    key_tag: int = Field(strict=True, ge=0, le=65535)

    @model_validator(mode="after")
    def _check_algorithm(self) -> _Detail:
        if self.algorithm_name != _ALGORITHMS.get(self.algorithm, "unknown"):
            raise ValueError("inconsistent DNSSEC algorithm name")
        return self

    def _identity(self) -> str:
        return f"algorithm {self.algorithm} ({self.algorithm_name}), key tag {self.key_tag}"


class DNSKEYDetail(_Detail):
    """RFC 4034 §2 public key description without encoded key data."""

    rrtype: Literal["DNSKEY"] = "DNSKEY"
    flags: int = Field(strict=True, ge=0, le=65535)
    protocol: Literal[3] = 3
    key_bits: int | None = Field(strict=True, gt=0)

    @model_validator(mode="after")
    def _check_key_bits(self) -> DNSKEYDetail:
        if self.algorithm in _RSA:
            if self.key_bits is None:
                raise ValueError("missing RSA modulus size")
        elif self.key_bits != _FIXED_KEYS.get(self.algorithm, (0, None))[1]:
            raise ValueError("inconsistent DNSKEY size")
        return self

    def display(self) -> str:
        """Show the key size separately from its algorithm."""
        size = f", {self.key_bits} bits" if self.key_bits else ""
        return f"DNSKEY {self._identity()}{size}, flags {self.flags}"


class DSDetail(_Detail):
    """RFC 4034 §5 delegation signer metadata."""

    rrtype: Literal["DS"] = "DS"
    digest_type: int = Field(strict=True, ge=1, le=255)
    digest_name: str
    digest_bytes: int = Field(strict=True, ge=1, le=65531)

    @model_validator(mode="after")
    def _check_digest(self) -> DSDetail:
        if (self.digest_name, self.digest_bytes) != _DIGESTS.get(
            self.digest_type, ("unknown", self.digest_bytes)
        ):
            raise ValueError("inconsistent DNSSEC digest name or size")
        return self

    def display(self) -> str:
        """Show the digest format without the digest."""
        return (
            f"DS {self._identity()}, digest {self.digest_type} ({self.digest_name}), "
            f"{self.digest_bytes} bytes"
        )


class RRSIGDetail(_Detail):
    """RFC 4034 §3 signature time window at the recorded observation."""

    rrtype: Literal["RRSIG"] = "RRSIG"
    type_covered: str
    inception: AwareDatetime
    expiration: AwareDatetime
    time_state: _Window

    @model_validator(mode="after")
    def _check_covered(self) -> RRSIGDetail:
        try:
            covered = dns.rdatatype.from_text(self.type_covered)
        except ValueError, dns.exception.DNSException:
            raise ValueError("invalid DNSSEC covered type") from None
        if self.type_covered != dns.rdatatype.to_text(covered):
            raise ValueError("invalid DNSSEC covered type")
        return self

    def display(self) -> str:
        """Describe timing only, independently of signature or chain validation."""
        return (
            f"RRSIG covers {self.type_covered}, {self._identity()}, "
            f"inception {self.inception.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}, "
            f"expiration {self.expiration.astimezone(UTC):%Y-%m-%dT%H:%M:%SZ}, "
            f"{self.time_state.replace('_', ' ')} at observation"
        )


DNSSECDetail = Annotated[DNSKEYDetail | DSDetail | RRSIGDetail, Field(discriminator="rrtype")]


def _rsa_bits(key: bytes) -> int:
    """RFC 3110 §2 prefixes the exponent with a one- or three-byte length."""
    offset = 1 if key[0] else 3
    length = int.from_bytes(key[:offset])
    if (offset > 1 and length <= _MAX_SHORT_EXPONENT) or offset + length >= len(key):
        raise ValueError("invalid RSA public key layout")
    modulus = key[offset + length :]
    if not key[offset] or not modulus[0]:
        raise ValueError("leading zero in RSA public key")
    return int.from_bytes(modulus).bit_length()


def _key_bits(row: DNSKEY) -> int | None:
    if row.protocol != _PROTOCOL or not row.key:
        raise ValueError("invalid DNSKEY fields")
    if row.algorithm in _RSA:
        return _rsa_bits(row.key)
    if fixed := _FIXED_KEYS.get(row.algorithm):
        if len(row.key) != fixed[0]:
            raise ValueError("invalid DNSKEY public key length")
        return fixed[1]
    return None


def _window(start: int, end: int) -> _Window:
    """RFC 1982 §3.2 leaves a half-cycle comparison undefined."""
    if min(start, end) == -_SERIAL_HALF or not 0 <= end - start < _SERIAL_HALF:
        return "indeterminate"
    if start > 0:
        return "before_inception"
    return "expired" if end < 0 else "within_window"


def _signature(row: RRSIG, observed_at: datetime) -> RRSIGDetail:
    """Resolve each 32-bit timestamp against the nearest epoch at capture (RFC 4034 §3.1.5)."""
    size = _SIGNATURE_BYTES.get(row.algorithm)
    if not row.signature or (size and len(row.signature) != size):
        raise ValueError("invalid RRSIG length")
    now = floor(observed_at.timestamp())
    start, end = (
        (serial - now + _SERIAL_HALF) % (2 * _SERIAL_HALF) - _SERIAL_HALF
        for serial in (row.inception, row.expiration)
    )
    return RRSIGDetail(
        algorithm=int(row.algorithm),
        algorithm_name=_ALGORITHMS.get(row.algorithm, "unknown"),
        key_tag=row.key_tag,
        type_covered=dns.rdatatype.to_text(row.type_covered),
        inception=datetime.fromtimestamp(now + start, UTC),
        expiration=datetime.fromtimestamp(now + end, UTC),
        time_state=_window(start, end),
    )


def _detail(record: DNSRecord, text: str) -> DNSSECDetail:
    row = dns.rdata.from_text("IN", record.rrtype, text, origin=dns.name.root, relativize=False)
    if isinstance(row, DNSKEY):
        return DNSKEYDetail(
            algorithm=int(row.algorithm),
            algorithm_name=_ALGORITHMS.get(row.algorithm, "unknown"),
            key_tag=row.key_id(),
            flags=int(row.flags),
            key_bits=_key_bits(row),
        )
    if isinstance(row, DS):
        return DSDetail(
            algorithm=int(row.algorithm),
            algorithm_name=_ALGORITHMS.get(row.algorithm, "unknown"),
            key_tag=row.key_tag,
            digest_type=int(row.digest_type),
            digest_name=_DIGESTS.get(row.digest_type, ("unknown", 0))[0],
            digest_bytes=len(row.digest),
        )
    if isinstance(row, RRSIG):
        return _signature(row, record.observed_at)
    raise ValueError("unexpected DNSSEC record class")


def dnssec_metadata(record: DNSRecord) -> tuple[DNSSECDetail, ...]:
    """Decode only DNSSEC answers. Do not return parser diagnostics containing record data."""
    if record.status != "answer" or record.rrtype not in {"DNSKEY", "DS", "RRSIG"}:
        return ()
    try:
        return tuple(_detail(record, text) for text in record.values)
    except dns.exception.DNSException, ValueError, OverflowError, OSError:
        raise ValueError("invalid DNSSEC record data") from None
