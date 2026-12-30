# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved RRSIG or attached signature → capture-relative times → checked replay.

A matching key tag or a time window that includes the observation cannot
establish whether a signature or a chain has been validated.
"""

from __future__ import annotations

import hashlib
import operator
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Literal

import dns.exception
import dns.name
import dns.rdata
import dns.rdatatype
from dns.rdtypes.ANY.RRSIG import RRSIG
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord

# The same rule covers direct verification failures and reported diagnostics.
DNSSEC_BOGUS_RULE = "dns.dnssec.bogus"

# IANA dns-sec-alg-numbers. Use registry mnemonics even for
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
_SIGNATURE_BYTES = {12: 64, 13: 64, 14: 96, 15: 64, 16: 114, 17: 64, 18: 2420, 23: 64}
_SERIAL_HALF = 1 << 31
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
type _Window = Literal["before_inception", "within_window", "expired", "indeterminate"]


def dnssec_algorithm(number: int) -> str:
    """Use the same registry name for a key, a delegation and a signature."""
    return _ALGORITHMS.get(number, "unknown")


class RRSIGDetail(BaseModel):
    """RFC 4034 §3 signature metadata. Saved records never disclose signer names."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    rrtype: Literal["RRSIG"] = "RRSIG"
    algorithm: int = Field(strict=True, ge=1, le=255)
    algorithm_name: str
    key_tag: int = Field(strict=True, ge=0, le=65535)
    type_covered: str
    inception: AwareDatetime
    expiration: AwareDatetime
    time_state: _Window
    signer: str | None = Field(
        default=None,
        max_length=253,
        pattern=r"^[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*$",
        exclude_if=operator.is_none,
    )
    fingerprint_sha256: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{64}$", exclude_if=operator.is_none
    )

    @model_validator(mode="after")
    def _check_identifiers(self) -> RRSIGDetail:
        if self.algorithm_name != dnssec_algorithm(self.algorithm):
            raise ValueError("inconsistent DNSSEC algorithm name")
        if (self.signer is None) != (self.fingerprint_sha256 is None):
            raise ValueError("incomplete attached signature identity")
        try:
            covered = dns.rdatatype.from_text(self.type_covered)
        except ValueError, dns.exception.DNSException:
            raise ValueError("invalid DNSSEC covered type") from None
        if self.type_covered != dns.rdatatype.to_text(covered):
            raise ValueError("invalid DNSSEC covered type")
        return self

    def check_capture(self, observed_at: datetime) -> None:
        """Re-resolve serial times at the saved observation, never at replay time."""
        expected = signature_times(observed_at, _seconds(self.inception), _seconds(self.expiration))
        if (self.inception, self.expiration, self.time_state) != expected:
            raise ValueError("RRSIG time state contradicts the observation")


def _seconds(instant: datetime) -> int:
    """Truncate captures to whole DNS seconds without floating-point rounding."""
    return (instant - _EPOCH) // timedelta(seconds=1)


def signature_times(
    observed_at: datetime, inception: int, expiration: int
) -> tuple[datetime, datetime, _Window]:
    """RFC 4034 §3.1.5. Resolve 32-bit times relative to the capture, including wrap."""
    now = _seconds(observed_at)
    start, end = (
        (serial - now + _SERIAL_HALF) % (2 * _SERIAL_HALF) - _SERIAL_HALF
        for serial in (inception, expiration)
    )
    try:
        first = _EPOCH + timedelta(seconds=now + start)
        last = _EPOCH + timedelta(seconds=now + end)
    except OverflowError:
        raise ValueError("RRSIG time outside representable range") from None
    return first, last, _window(start, end)


def _window(start: int, end: int) -> _Window:
    """RFC 1982 §3.2 leaves a half-cycle comparison undefined."""
    if min(start, end) == -_SERIAL_HALF or not 0 <= end - start < _SERIAL_HALF:
        return "indeterminate"
    if start > 0:
        return "before_inception"
    return "expired" if end < 0 else "within_window"


def _signature(text: str, observed_at: datetime) -> RRSIGDetail:
    row = dns.rdata.from_text("IN", "RRSIG", text, origin=dns.name.root, relativize=False)
    if not isinstance(row, RRSIG):
        raise ValueError("invalid RRSIG data")
    return signature_detail(row, observed_at, attached=False)


def signature_detail(row: RRSIG, observed_at: datetime, *, attached: bool) -> RRSIGDetail:
    """Fingerprint only live signatures bound to a covered RRset by the resolver adapter."""
    size = _SIGNATURE_BYTES.get(row.algorithm)
    if not row.signature or (size and len(row.signature) != size):
        raise ValueError("invalid RRSIG length")
    first, last, state = signature_times(observed_at, row.inception, row.expiration)
    return RRSIGDetail(
        algorithm=int(row.algorithm),
        algorithm_name=dnssec_algorithm(row.algorithm),
        key_tag=row.key_tag,
        type_covered=dns.rdatatype.to_text(row.type_covered),
        inception=first,
        expiration=last,
        time_state=state,
        signer=row.signer.to_text(omit_final_dot=True).lower() if attached else None,
        fingerprint_sha256=hashlib.sha256(row.signature).hexdigest() if attached else None,
    )


def dnssec_metadata(record: DNSRecord) -> tuple[RRSIGDetail, ...]:
    """Decode saved RRSIG answers without exposing record data in parser errors."""
    if record.status != "answer" or record.rrtype != "RRSIG":
        return ()
    try:
        return tuple(_signature(text, record.observed_at) for text in record.values)
    except dns.exception.DNSException, ValueError, OverflowError, OSError:
        raise ValueError("invalid RRSIG record data") from None
