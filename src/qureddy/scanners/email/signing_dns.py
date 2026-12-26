# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Explicit online message → DKIM and ARC owners → bounded TXT lookups.

One instance per message → one cache of successful and failed selector lookups
Exact TXT question → original DNS observation plus key or failure reason
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from qureddy.core.dns import MAX_DNS_NAME
from qureddy.core.target_models import HOSTNAME_PATTERN
from qureddy.scanners.common.dns_query import resolve_record
from qureddy.scanners.common.dns_txt import resolve_txt
from qureddy.scanners.email.saved_key import SavedKey, key_from_txt

if TYPE_CHECKING:
    from collections.abc import Mapping

    from qureddy.core.dns import DNSRecord
    from qureddy.scanners.common.dns_resolver import LoopbackResolver

type KeyFailure = Literal["no_key", "revoked", "temporary_error", "unchecked"]
# QuReddy per-message budget. DKIM and ARC share it, including failed questions.
_MAX_OWNERS = 8


def _valid_owner(owner: str) -> bool:
    """The combined RFC 6376 §3.6.2.1 question can exceed either input's length."""
    selector, _, signer = owner.partition("._domainkey.")
    return bool(
        len(owner) <= MAX_DNS_NAME
        and HOSTNAME_PATTERN.fullmatch(selector)
        and HOSTNAME_PATTERN.fullmatch(signer)
    )


def _key(record: DNSRecord) -> SavedKey | KeyFailure:
    """RFC 6376 §§3.6.2.2 and 6.1.2. Never choose between ambiguous TXT records."""
    if not record.usable_response:
        return "temporary_error"
    if len(record.values) != 1:
        return "no_key"
    try:
        saved = key_from_txt(record.name, record.values[0].encode("ascii"))
    except ValueError:
        return "no_key"
    return saved if saved is not None else "revoked"


class SigningDNS:
    """Share the message's lookup limit across DKIM and ARC without guessing selectors."""

    def __init__(self, local: LoopbackResolver | None = None) -> None:
        """Start a fresh lookup budget and provenance list for this message."""
        self._local = local
        self._cache: dict[str, SavedKey | KeyFailure] = {}
        self._records: list[DNSRecord] = []

    @property
    def records(self) -> tuple[DNSRecord, ...]:
        """Preserve actual responses in question order without adding DNSSEC claims."""
        return tuple(self._records)

    @property
    def failures(self) -> Mapping[str, KeyFailure]:
        """Expose only the sanitized outcome for each unverified owner."""
        return {name: value for name, value in self._cache.items() if isinstance(value, str)}

    def _resolve(self, owner: str) -> SavedKey | KeyFailure:
        """Charge each distinct owner once, including failures and missing records."""
        if len(self._cache) >= _MAX_OWNERS or not _valid_owner(owner):
            return "unchecked"
        if self._local is not None:
            if not self._local.contains(owner):
                return "unchecked"
            record = resolve_record(owner, "TXT", self._local)
        else:
            record = resolve_txt(owner)
        if (record.name, record.rrtype) != (owner, "TXT"):
            return "no_key"
        self._records.append(record)
        return _key(record)

    def keys(self, owners: tuple[str, ...]) -> dict[str, SavedKey]:
        """Return only keys requested in this call, in first-seen message order."""
        selected: dict[str, SavedKey] = {}
        for name in owners:
            owner = name.lower().removesuffix(".")
            if owner not in self._cache:
                self._cache[owner] = self._resolve(owner)
            value = self._cache[owner]
            if isinstance(value, SavedKey):
                selected[owner] = value
        return selected
