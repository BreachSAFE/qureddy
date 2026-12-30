# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Explicit domain → policy TXT and mail routes → ordinary email receipt.

Policy questions never follow SPF mechanisms or report destinations.
An SMTP host remains the exact policy subject. Only DMARC can inherit policy.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.dns import MAX_DNS_NAME, dmarc_owner, transport_owners
from qureddy.core.email import EmailReceipt, bimi_owner
from qureddy.core.errors import TargetParseError
from qureddy.core.models import EmailDomainTarget
from qureddy.scanners.common.dmarc import policy_owners, policy_search_complete
from qureddy.scanners.common.dns_query import resolve_record
from qureddy.scanners.common.dns_routes import mail_domain, mail_routes
from qureddy.scanners.common.dns_txt import resolve_txt
from qureddy.scanners.common.dns_unbound import live_resolver

if TYPE_CHECKING:
    from collections.abc import Callable

    from qureddy.core.dns import DNSRecord
    from qureddy.scanners.common.dns_resolver import LoopbackResolver


def policy_target(domain: str) -> EmailDomainTarget:
    """Validate the full question names before any name reaches the resolver."""
    host = domain.lower().removesuffix(".")
    target = EmailDomainTarget(host=host, original_input=domain, locator=f"email://{host}")
    if not mail_domain(host):
        raise TargetParseError("supply a mail domain or a local .eml or JSON file")
    if max(map(len, transport_owners(host))) > MAX_DNS_NAME:
        raise TargetParseError("mail domain too long for policy records")
    return target


def published_policy(domain: str) -> tuple[EmailDomainTarget, EmailReceipt]:
    """Reuse the same owner syntax and policy interpretation as saved DNS snapshots."""
    target = policy_target(domain)
    with live_resolver(target.host) as resolver:
        records = policy_records(target.host, resolver)
    return target, EmailReceipt(domain=target.host, dns=records)


def _policy_txt(
    host: str, lookup: Callable[[str], DNSRecord], *, boundary: str | None = None
) -> tuple[DNSRecord, ...]:
    """Stop at an internal zone boundary before trying its parent."""
    rows = [lookup(host)]
    for owner in policy_owners(host):
        record = lookup(dmarc_owner(owner))
        rows.append(record)
        if owner == boundary or not record.usable_response:
            break
        if policy_search_complete(owner, host, record.values):
            break
    rows.extend(lookup(name) for name in transport_owners(host))
    owner = bimi_owner(host)
    if len(owner) <= MAX_DNS_NAME:
        rows.append(lookup(owner))
    return tuple(rows)


def policy_records(host: str, local: LoopbackResolver | None) -> tuple[DNSRecord, ...]:
    """Collect identical policy and route evidence with and without an inbox."""
    if local is None:
        txt = _policy_txt(host, resolve_txt)
    else:
        txt = _policy_txt(
            host, lambda name: resolve_record(name, "TXT", local), boundary=local.zone
        )
    return (*txt, *mail_routes(host, local))
