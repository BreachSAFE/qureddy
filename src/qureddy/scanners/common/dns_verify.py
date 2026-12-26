# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Direct positive DNS answer + operator DNSKEY → verification of that RRset only.

No resolver flags or returned keys establish trust. This does not validate a
delegation chain, prove denial of existence, authenticate aliases or cache data.
"""

from __future__ import annotations

import warnings
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Literal

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
from dns.rdtypes.ANY.DNSKEY import DNSKEY
from dns.rdtypes.ANY.RRSIG import RRSIG
from dns.rdtypes.dnskeybase import Flag

from qureddy.core.dnssec import signature_times

if TYPE_CHECKING:
    from collections.abc import Iterator

type _Status = Literal["secure", "bogus", "indeterminate"]
_ALIASES = {dns.rdatatype.CNAME, dns.rdatatype.DNAME}
_DNSKEY_PROTOCOL = 3  # RFC 4034 §2.1.2


def _complete_response(response: dns.message.QueryMessage) -> bool:
    """Ignore the AD bit. Only a complete response to a single query is eligible."""
    return (
        response.flags & (dns.flags.QR | dns.flags.TC) == dns.flags.QR
        and response.opcode() == dns.opcode.QUERY
        and response.rcode() == dns.rcode.NOERROR
        and len(response.question) == 1
    )


def _direct_owner(answer: dns.resolver.Answer, apex: dns.name.Name) -> bool:
    """An alias or wildcard requires proof beyond a signature over the final RRset."""
    if answer.rdclass != dns.rdataclass.IN or not answer.qname.is_subdomain(apex):
        return False
    if answer.canonical_name != answer.qname or answer.qname.is_wild():
        return False
    return not any(row.rdtype in _ALIASES for row in answer.response.answer)


def _direct_answer(answer: dns.resolver.Answer, apex: dns.name.Name) -> dns.rrset.RRset | None:
    """Require a complete, positive response to the exact question in the pinned zone."""
    response = answer.response
    if not _complete_response(response) or not _direct_owner(answer, apex):
        return None
    question = answer.qname, answer.rdclass, answer.rdtype, dns.rdatatype.NONE
    if not response.question[0].full_match(*question):
        return None
    matches = [row for row in response.answer if row.full_match(*question)]
    return answer.rrset if len(matches) == 1 and matches[0] is answer.rrset else None


def _signatures(answer: dns.resolver.Answer, apex: dns.name.Name) -> Iterator[RRSIG]:
    """RFC 4035 §5.3.1 binds the enclosing owner and class as well as the covered type."""
    for row in answer.response.answer:
        if row.full_match(answer.qname, answer.rdclass, dns.rdatatype.RRSIG, answer.rdtype):
            for signature in row:
                if isinstance(signature, RRSIG) and signature.signer == apex:
                    yield signature


def _time_blocker(signature: RRSIG, now: datetime) -> Literal["indeterminate", "bogus"] | None:
    """Share the capture-time serial arithmetic with offline replay."""
    _, _, state = signature_times(now, signature.inception, signature.expiration)
    if state == "indeterminate":
        return "indeterminate"
    if state != "within_window":
        return "bogus"
    # dnspython compares ordinary integer timestamps and cannot check a wrapped interval.
    return "indeterminate" if signature.inception > signature.expiration else None


def _zone_key(dnskey: str) -> DNSKEY:
    """RFC 4034 §2.1 permits only zone signing keys with protocol 3."""
    key = dns.rdata.from_text("IN", "DNSKEY", dnskey)
    if not isinstance(key, DNSKEY) or key.protocol != _DNSKEY_PROTOCOL:
        raise ValueError("invalid DNSKEY protocol")
    if not key.flags & Flag.ZONE or key.flags & Flag.REVOKE:
        raise ValueError("expected an active zone signing key")
    return key


@contextmanager
def dnssec_imports() -> Iterator[None]:
    """Limit the optional DSA adapter warning to dnspython backend imports."""
    from cryptography.utils import CryptographyDeprecationWarning  # noqa: PLC0415

    with warnings.catch_warnings():
        # dnspython 2.9.2 imports its unused DSA adapter even for modern keys.
        warnings.filterwarnings(
            "ignore",
            message=r"DSA is deprecated and support will be removed",
            category=CryptographyDeprecationWarning,
            module=r"^dns\.dnssecalgs\.dsa$",
        )
        yield


def _load_pin(apex: dns.name.Name, dnskey: str) -> dns.rrset.RRset:
    """A malformed or unsupported operator pin is not evidence of a bad signature."""
    key = _zone_key(dnskey)
    with dnssec_imports():
        from dns import dnssec  # noqa: PLC0415
        from dns.dnssecalgs import get_algorithm_cls  # noqa: PLC0415

    if not dnssec.default_policy.ok_to_validate(key):
        raise ValueError("unsupported DNSKEY algorithm")
    get_algorithm_cls(key.algorithm).public_cls.from_dnskey(key)
    return dns.rrset.from_rdata(apex, 0, key)


def _verify_signature(
    rows: dns.rrset.RRset, signature: RRSIG, pin: dns.rrset.RRset, now: datetime
) -> _Status:
    """RFC 4035 §5.3.4 requires a separate proof for an expanded wildcard."""
    from dns import dnssec  # noqa: PLC0415 -- loaded with the operator pin

    if signature.labels < len(rows.name) - 1:
        return "indeterminate"
    if signature.labels != len(rows.name) - 1:
        return "bogus"
    if state := _time_blocker(signature, now):
        return state
    try:
        dnssec.validate_rrsig(rows, signature, {pin.name: pin}, now=int(now.timestamp()))
    except dns.exception.ValidationFailure:
        return "bogus"
    return "secure"


def _verify(
    rows: dns.rrset.RRset, signatures: Iterator[RRSIG], pin: dns.rrset.RRset, now: datetime
) -> _Status:
    """A valid direct signature suffices even if another key also signed the RRset."""
    outcome: _Status = "bogus"
    for signature in signatures:
        state = _verify_signature(rows, signature, pin, now)
        if state == "secure":
            return state
        if state == "indeterminate":
            outcome = state
    return outcome


def verify_local_answer(
    answer: dns.resolver.Answer, *, zone: str, dnskey: str, observed_at: datetime | None = None
) -> _Status:
    """Use one capture instant for RFC 4035 §5.3.1 and the public observation."""
    now = observed_at or datetime.now(UTC)
    try:
        apex = dns.name.from_text(zone)
        rows = _direct_answer(answer, apex)
        if not rows:
            return "indeterminate"
        from cryptography.exceptions import UnsupportedAlgorithm  # noqa: PLC0415

        try:
            return _verify(rows, _signatures(answer, apex), _load_pin(apex, dnskey), now)
        except UnsupportedAlgorithm:
            return "indeterminate"
    except ImportError, ValueError, dns.exception.DNSException:
        # Invalid configuration or an unsupported library backend cannot establish trust.
        return "indeterminate"
