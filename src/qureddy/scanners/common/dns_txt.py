# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One absolute TXT question → canonical DNS evidence with resolver provenance."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

import dns.exception
import dns.resolver
from dns.rdtypes.ANY.TXT import TXT

from qureddy.core.dns import DNSRecord
from qureddy.scanners.common.dns_resolver import lab_resolver


def _value(record: object) -> str:
    """RFC 7208 §3.3. Join segments of one resource record, never separate records."""
    if not isinstance(record, TXT):
        raise ValueError("unexpected record type")
    return b"".join(record.strings).decode("utf-8")


def resolve_txt(name: str) -> DNSRecord:
    """Keep a negative answer distinct from a DNS error. Do not infer DNSSEC trust."""
    status: Literal["nxdomain", "nodata", "error"]
    source = "loopback-resolver"
    try:
        local = lab_resolver(name)
        if local is None:
            source = "system-resolver"
        query = local.resolve if local else dns.resolver.resolve
        result = query(f"{name}.", "TXT", search=False, lifetime=1.5)
        if result.rrset is None:
            raise dns.resolver.NoAnswer
        return DNSRecord(
            name=name,
            rrtype="TXT",
            source=source,
            observed_at=datetime.now(UTC),
            ttl=result.rrset.ttl,
            values=tuple(_value(row) for row in result.rrset),
        )
    except dns.resolver.NXDOMAIN:
        status = "nxdomain"
    except dns.resolver.NoAnswer:
        status = "nodata"
    except dns.exception.DNSException, OSError, ValueError:
        status = "error"
    return DNSRecord(
        name=name,
        rrtype="TXT",
        source=source,
        observed_at=datetime.now(UTC),
        status=status,
    )
