# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One absolute DNS question → typed response, including negative and failed answers."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Literal

import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver
from dns.rdtypes.ANY.TXT import TXT

from qureddy.core.dns import DNSRecord

if TYPE_CHECKING:
    from dns.rrset import RRset

    from qureddy.scanners.common.dns_resolver import LabResolver

type Question = Literal["TXT", "MX", "TLSA"]
PINNED_SOURCE = "loopback-pinned-dnskey"


def _values(rrset: RRset, kind: Question) -> tuple[str, ...]:
    """Join segments of a single TXT record only (RFC 7208 §3.3)."""
    if rrset.rdtype != dns.rdatatype.from_text(kind):
        raise ValueError("unexpected record type")
    return tuple(
        b"".join(row.strings).decode("utf-8") if isinstance(row, TXT) else row.to_text()
        for row in rrset
    )


def _positive(
    name: str, kind: Question, answer: dns.resolver.Answer, local: LabResolver | None, source: str
) -> DNSRecord:
    """Retain the original question and verify positive answers before using their values."""
    if not answer.rrset:
        raise dns.resolver.NoAnswer
    observed_at = datetime.now(UTC)
    verdict: Literal["secure", "bogus", "indeterminate"] = "indeterminate"
    if local and local.dnskey:
        from qureddy.scanners.common.dns_verify import verify_local_answer  # noqa: PLC0415

        expected = dns.name.from_text(name), dns.rdatatype.from_text(kind)
        if (answer.qname, answer.rdtype) != expected:
            raise ValueError("DNS answer does not match the requested question")
        verdict = verify_local_answer(
            answer, zone=local.zone, dnskey=local.dnskey, observed_at=observed_at
        )
    return DNSRecord(
        name=name,
        rrtype=kind,
        source=source,
        observed_at=observed_at,
        ttl=answer.rrset.ttl,
        dnssec=verdict,
        values=_values(answer.rrset, kind),
    )


def _source(name: str, kind: Question, local: LabResolver | None) -> str:
    """Select provenance at the same boundary that enforces the resolver scope."""
    if local is None:
        if kind != "TXT":
            raise ValueError("mail route resolution requires a configured test zone")
        return "system-resolver"
    if not local.contains(name):
        raise ValueError("question outside the configured test zone")
    return PINNED_SOURCE if local.dnskey else "loopback-resolver"


def resolve_record(name: str, kind: Question, local: LabResolver | None) -> DNSRecord:
    """Keep route questions confined to the designated loopback zone."""
    source = _source(name, kind, local)
    status: Literal["nxdomain", "nodata", "error"]
    try:
        query = local.resolve if local else dns.resolver.resolve
        result = query(f"{name}.", kind, search=False, lifetime=1.5)
        return _positive(name, kind, result, local, source)
    except dns.resolver.NXDOMAIN:
        status = "nxdomain"
    except dns.resolver.NoAnswer:
        status = "nodata"
    except dns.exception.DNSException, OSError, ValueError:
        status = "error"
    return DNSRecord(
        name=name, rrtype=kind, source=source, observed_at=datetime.now(UTC), status=status
    )
