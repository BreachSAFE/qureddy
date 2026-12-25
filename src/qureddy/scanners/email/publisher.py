# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Explicit domain → policy TXT and local mail routes → ordinary email receipt.

Policy questions never follow SPF mechanisms or report destinations.
An SMTP host remains the exact policy subject. Only DMARC can inherit policy.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.dns import MAX_DNS_NAME
from qureddy.core.email import EmailReceipt, bimi_owner
from qureddy.core.errors import TargetParseError
from qureddy.core.models import EmailDomainTarget
from qureddy.scanners.common.dns_local import local_routes, mail_resolver
from qureddy.scanners.common.dns_query import resolve_record
from qureddy.scanners.common.dns_txt import resolve_txt
from qureddy.scanners.email.dmarc import policy_owners, policy_search_complete

if TYPE_CHECKING:
    from collections.abc import Callable

    from qureddy.core.dns import DNSRecord
    from qureddy.scanners.common.dns_resolver import LabResolver


def policy_target(domain: str) -> EmailDomainTarget:
    """Validate the full question names before any name reaches the resolver."""
    host = domain.lower().removesuffix(".")
    target = EmailDomainTarget(host=host, original_input=domain, locator=f"email://{host}")
    excluded = (".localhost", ".invalid", ".local")
    if "." not in host or host.endswith(excluded):
        raise TargetParseError("supply a mail domain or a local .eml or JSON file")
    if len(f"_smtp._tls.{host}") > MAX_DNS_NAME:
        raise TargetParseError("mail domain too long for policy records")
    return target


def published_policy(domain: str) -> tuple[EmailDomainTarget, EmailReceipt]:
    """Reuse the same owner syntax and policy interpretation as saved DNS snapshots."""
    target = policy_target(domain)
    records = policy_records(target.host, mail_resolver(target.host))
    return target, EmailReceipt(domain=target.host, dns=records)


def _policy_txt(
    host: str, lookup: Callable[[str], DNSRecord], *, boundary: str | None = None
) -> tuple[DNSRecord, ...]:
    """Stop at an internal zone boundary before trying its parent."""
    rows = [lookup(host)]
    for owner in policy_owners(host):
        record = lookup(f"_dmarc.{owner}")
        rows.append(record)
        if owner == boundary or not record.usable_response:
            break
        if policy_search_complete(owner, host, record.values):
            break
    rows.extend(lookup(f"{prefix}.{host}") for prefix in ("_mta-sts", "_smtp._tls"))
    owner = bimi_owner(host)
    if len(owner) <= MAX_DNS_NAME:
        rows.append(lookup(owner))
    return tuple(rows)


def policy_records(host: str, local: LabResolver | None) -> tuple[DNSRecord, ...]:
    """Collect identical policy and route evidence with and without an inbox."""
    if local is None:
        return _policy_txt(host, resolve_txt)
    txt = _policy_txt(host, lambda name: resolve_record(name, "TXT", local), boundary=local.zone)
    if host != local.zone:
        return txt
    return (*txt, *local_routes(host, local))
