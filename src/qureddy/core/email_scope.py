# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical evidence → bound signatures and negotiations → scoring and posture.

A message digest alone cannot transfer an examination between assets. The TLS
projection and the saved SMTP receipt must also describe the same exchange.
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING

from qureddy.core.email import DKIMSignature
from qureddy.core.email_policy import DeliveryContext
from qureddy.core.vocabulary import ObservationType

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from qureddy.core.models import Evidence


def delivery_groups(
    evidence: Sequence[Evidence],
) -> Iterator[tuple[Evidence, DeliveryContext, tuple[Evidence, ...]]]:
    """Join only examined signatures on the asset, digest and exact author domain."""
    signatures: dict[tuple[str, str, str], list[Evidence]] = defaultdict(list)
    for item in evidence:
        sig = item.email
        if isinstance(sig, DKIMSignature) and item.evidence_type == "email.dkim.signature":
            key = item.asset_id, sig.message_sha256, sig.from_domain.lower()
            signatures[key].append(item)
    for row in evidence:
        context = row.email
        if not isinstance(context, DeliveryContext):
            continue
        claims: tuple[Evidence, ...] = ()
        if (
            context.dkim_examination == "signed"
            and context.message_sha256
            and context.author_domain
        ):
            key = row.asset_id, context.message_sha256, context.author_domain.lower()
            claims = tuple(signatures.get(key, ()))
        yield row, context, claims


def has_bound_negotiation(row: Evidence) -> bool:
    """Conflicting, offered or incomplete parameters cannot establish SMTP protection."""
    if not isinstance(row.email, DeliveryContext) or not (session := row.email.transport):
        return False
    return (
        session.has_negotiation
        and row.evidence_type == "tls.negotiation"
        and row.protocol == "tls"
        and row.observation_type is ObservationType.NEGOTIATED
        and row.failure_category is None
        and (row.protocol_version, row.cipher_suite, row.negotiated_group)
        == (session.tls, session.cipher, session.group)
    )


def scoped_observations(evidence: Sequence[Evidence]) -> tuple[Evidence, ...]:
    """Keep unrelated signatures out of posture, preserving the original forensic record."""
    groups = tuple(delivery_groups(evidence))
    linked = {row.id for _, _, signatures in groups for row in signatures}
    rows = tuple(
        row for row in evidence if not isinstance(row.email, DKIMSignature) or row.id in linked
    )
    if len(groups) <= 1:
        return rows
    # Multiple imports have no natural file order. Keep one asset's facts together.
    return tuple(sorted(rows, key=lambda row: (row.asset_id, row.id)))
