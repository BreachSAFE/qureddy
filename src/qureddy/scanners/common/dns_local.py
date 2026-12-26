# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Internal mail DNS → operator-selected loopback resolver → canonical route records.

Only the configured zone apex can initiate a route check. Related SMTP owners
must remain inside that same zone. No public resolver fallback or peer connections.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.dns import MAX_DNS_NAME
from qureddy.core.email_routes import mx_routes, smtp_owners
from qureddy.core.errors import TargetParseError
from qureddy.scanners.common.dns_query import resolve_record
from qureddy.scanners.common.dns_resolver import lab_resolver

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord
    from qureddy.scanners.common.dns_resolver import LabResolver

# Bound loopback work even when a lab MX set includes many priorities.
_MAX_ROUTES = 8


def _local_owners(mx: DNSRecord, resolver: LabResolver) -> list[str]:
    """Retain the MX even when its data is malformed or excludes inbound mail."""
    try:
        hosts = mx_routes(mx)
    except ValueError:
        return []
    local = {host for host in hosts or () if resolver.contains(host)}
    names = sorted(name for name in smtp_owners(local) if len(name) <= MAX_DNS_NAME)
    return names[:_MAX_ROUTES]


def local_routes(host: str, resolver: LabResolver) -> tuple[DNSRecord, ...]:
    """Use the same MX interpretation for collection and assessment."""
    if resolver.zone != host or not host.endswith(".test"):
        raise TargetParseError("expected a configured internal mail domain")
    mx = resolve_record(host, "MX", resolver)
    return (mx, *(resolve_record(name, "TLSA", resolver) for name in _local_owners(mx, resolver)))


def mail_resolver(host: str) -> LabResolver | None:
    """Resolve operator configuration once for the whole mail transaction."""
    try:
        return lab_resolver(host)
    except OSError, ValueError:
        raise TargetParseError("invalid internal DNS configuration") from None


def local_mail_records(host: str) -> tuple[DNSRecord, ...]:
    """Read only the explicitly configured loopback zone for a DNS-only report."""
    resolver = mail_resolver(host)
    if resolver is None or resolver.zone != host:
        raise TargetParseError("expected an exact configured .test mail domain")
    return (resolve_record(host, "TXT", resolver), *local_routes(host, resolver))
