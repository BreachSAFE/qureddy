# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Use the same resolver selection for email policy, DKIM and ARC."""

from __future__ import annotations

from datetime import UTC, datetime

from qureddy.core.dns import DNSRecord
from qureddy.scanners.common.dns_query import resolve_record
from qureddy.scanners.common.dns_resolver import configured_resolver


def resolve_txt(name: str) -> DNSRecord:
    """A bad DNS configuration must never retry on the system resolver."""
    try:
        resolver = configured_resolver(name)
    except OSError, ValueError:
        return DNSRecord(
            name=name,
            rrtype="TXT",
            source="loopback-resolver",
            observed_at=datetime.now(UTC),
            status="error",
        )
    return resolve_record(name, "TXT", resolver)
