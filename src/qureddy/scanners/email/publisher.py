# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Explicit domain → mail policy TXT records only → ordinary email receipt.

No lookup is derived from message headers, SPF mechanisms or report destinations.
An SMTP host remains the exact policy subject. Only DMARC can inherit policy.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.dns import MAX_DNS_NAME
from qureddy.core.email import EmailReceipt, bimi_owner
from qureddy.core.errors import TargetParseError
from qureddy.core.models import EmailDomainTarget
from qureddy.scanners.common.dns_txt import resolve_txt
from qureddy.scanners.email.dmarc import policy_owners, policy_search_complete

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord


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
    return target, EmailReceipt(domain=target.host, dns=policy_records(target.host))


def policy_records(host: str) -> tuple[DNSRecord, ...]:
    """Use identical questions for the explicit author with and without an inbox."""
    rows = [resolve_txt(host)]
    for owner in policy_owners(host):
        record = resolve_txt(f"_dmarc.{owner}")
        rows.append(record)
        if record.status == "error" or policy_search_complete(owner, host, record.values):
            break
    rows.extend(resolve_txt(f"{prefix}.{host}") for prefix in ("_mta-sts", "_smtp._tls"))
    owner = bimi_owner(host)
    if len(owner) <= MAX_DNS_NAME:
        rows.append(resolve_txt(owner))
    return tuple(rows)
