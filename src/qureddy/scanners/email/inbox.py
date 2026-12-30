# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Operator-selected inbox → exact author → original message and DNS in one receipt.

Select the inbox only from explicit operator configuration. Verify the author
before using signing owners from the message. Never infer transport from inbox TLS.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.email import EmailReceipt
from qureddy.core.errors import TargetParseError
from qureddy.scanners.common.dns_unbound import live_resolver
from qureddy.scanners.email.eml import message_author_domain, parse_message
from qureddy.scanners.email.message_format import MAX_MESSAGE_BYTES
from qureddy.scanners.email.publisher import policy_records, policy_target
from qureddy.scanners.email.signing_dns import SigningDNS

if TYPE_CHECKING:
    from collections.abc import Callable

    from qureddy.core.models import EmailDomainTarget


def _collect(endpoint: str, author: str, user: str, password: Callable[[], str]) -> bytes:
    """Only an IMAPS endpoint can request a dedicated inbox credential."""
    if endpoint.startswith("imaps://"):
        from qureddy.scanners.email.imap_inbox import collect_imaps  # noqa: PLC0415

        return collect_imaps(endpoint, author, user, password)
    from qureddy.scanners.email.mailhog import collect_mailhog  # noqa: PLC0415

    return collect_mailhog(endpoint, author)


def read_inbox(
    domain: str, endpoint: str, *, user: str, password: Callable[[], str]
) -> tuple[EmailDomainTarget, EmailReceipt]:
    """Collect an exact-author message. No body, account or endpoint enters the receipt."""
    target = policy_target(domain)
    raw = _collect(endpoint, target.host, user, password)
    if not raw or len(raw) > MAX_MESSAGE_BYTES or message_author_domain(raw) != target.host:
        raise OSError("inbox returned no matching original")
    with live_resolver(target.host) as resolver:
        keys = SigningDNS(resolver)
        receipt = parse_message(raw, profile=keys, recovery="report")
        if not receipt.local or receipt.local.author_domain != target.host:
            raise TargetParseError("inconsistent message author")
        dns = policy_records(target.host, resolver) + keys.records
    return target, EmailReceipt(domain=target.host, local=receipt.local, dns=dns)
