# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Recipient → mail publications and MX-bound TLSA → optional DNS-only key inventory.

The configured resolver owns its zone. Ordinary domains can receive mail
through another provider. Neither path opens a connection to a mail server.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.dns import MAX_DNS_NAME, dmarc_owner, transport_owners
from qureddy.core.dns_inventory import INVENTORY_QUESTIONS
from qureddy.core.email_routes import mx_routes, smtp_owners
from qureddy.core.errors import TargetParseError
from qureddy.core.target_models import is_fqdn
from qureddy.scanners.common.dns_query import resolve_record
from qureddy.scanners.common.dns_resolver import ordinary_name
from qureddy.scanners.common.dns_unbound import live_resolver

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord
    from qureddy.scanners.common.dns_resolver import LoopbackResolver

# Bound the number of distinct SMTP policy questions even with many MX records.
_MAX_ROUTES = 8


def mail_domain(host: str) -> bool:
    """Use the same qualified name rules for recipient domains and provider hosts."""
    return is_fqdn(host) and (host.endswith(".test") or ordinary_name(host))


def _eligible(host: str, resolver: LoopbackResolver | None) -> bool:
    """Keep test-zone records private and accept hosted delivery for ordinary domains."""
    return is_fqdn(host) and (resolver.contains(host) if resolver else ordinary_name(host))


def _owners(mx: DNSRecord, resolver: LoopbackResolver | None) -> list[str]:
    """Only the selected MX set can authorize a related DNS question."""
    try:
        hosts = mx_routes(mx) or set()
    except ValueError:
        return []
    selected = {host for host in hosts if _eligible(host, resolver)}
    names = sorted(name for name in smtp_owners(selected) if len(name) <= MAX_DNS_NAME)
    return names[:_MAX_ROUTES]


def mail_routes(host: str, resolver: LoopbackResolver | None) -> tuple[DNSRecord, ...]:
    """Retain MX failures and Null MX without inventing any TLSA questions."""
    if resolver is not None and not resolver.allows_routes(host):
        return ()
    mx = resolve_record(host, "MX", resolver)
    return (mx, *(resolve_record(name, "TLSA", resolver) for name in _owners(mx, resolver)))


def mail_records(host: str) -> tuple[DNSRecord, ...]:
    """Collect standalone DNS evidence in one transaction, keeping labs unchanged."""
    if not mail_domain(host):
        raise TargetParseError("expected a fully qualified mail domain")
    with live_resolver(host) as resolver:
        if resolver is None or resolver.zone is not None or not resolver.validator_name:
            return _records(host, resolver)
        resolver.inventory_owner = host
        # Finish the policy questions first so inventory never consumes their proof budget.
        return (
            *_records(host, resolver),
            *(resolve_record(host, kind, resolver) for kind in INVENTORY_QUESTIONS),
        )


def _records(host: str, resolver: LoopbackResolver | None) -> tuple[DNSRecord, ...]:
    if resolver is not None and not resolver.allows_routes(host):
        raise TargetParseError("expected an exact configured .test mail domain")
    owners = (host, dmarc_owner(host), *transport_owners(host))
    return (
        *(resolve_record(name, "TXT", resolver) for name in owners if len(name) <= MAX_DNS_NAME),
        resolve_record(host, "CAA", resolver),
        *mail_routes(host, resolver),
    )
