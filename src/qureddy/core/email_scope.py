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
from qureddy.core.quscore import QUSCORE_MAX
from qureddy.core.vocabulary import ObservationType

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from qureddy.core.email import DKIMAssessment
    from qureddy.core.email_score import EmailScore
    from qureddy.core.models import Evidence, Finding


def dkim_by_evidence(
    findings: Sequence[Finding], evidence: Sequence[Evidence]
) -> dict[str, DKIMAssessment]:
    """Bind assessments to signatures only. Supporting DNS responses are not signatures."""
    signatures = {row.id: row.asset_id for row in evidence if isinstance(row.email, DKIMSignature)}
    return {
        ref: finding.dkim
        for finding in findings
        if finding.dkim is not None
        for ref in finding.evidence_ids
        if signatures.get(ref) == finding.asset_id
    }


def has_null_mx(findings: Sequence[Finding]) -> bool:
    """Only the recipient's explicit Null MX excludes inbound transport (RFC 7505 §3)."""
    return any(item.finding_type == "email.dane.not_applicable" for item in findings)


def _message_key(item: Evidence) -> tuple[str, str, str] | None:
    """Bind examined signatures to their asset, message and exact author domain."""
    data = item.email
    if isinstance(data, DKIMSignature) and item.evidence_type == "email.dkim.signature":
        return item.asset_id, data.message_sha256, data.from_domain.lower()
    if (
        isinstance(data, DeliveryContext)
        and data.dkim_examination == "signed"
        and data.message_sha256
        and data.author_domain
    ):
        return item.asset_id, data.message_sha256, data.author_domain.lower()
    return None


def _signature_index(evidence: Sequence[Evidence]) -> dict[tuple[str, str, str], list[Evidence]]:
    signatures: dict[tuple[str, str, str], list[Evidence]] = defaultdict(list)
    for item in evidence:
        if isinstance(item.email, DKIMSignature) and (key := _message_key(item)):
            signatures[key].append(item)
    return signatures


def delivery_groups(
    evidence: Sequence[Evidence],
) -> Iterator[tuple[Evidence, DeliveryContext, tuple[Evidence, ...]]]:
    """Retain every delivery, including messages without a bound signature."""
    signatures = _signature_index(evidence)
    for row in evidence:
        if isinstance(row.email, DeliveryContext):
            key = _message_key(row)
            yield row, row.email, tuple(signatures.get(key, ())) if key else ()


def delivery_priority(
    entry: tuple[str, EmailScore],
) -> tuple[bool, int, bool, bool, bool, int, str]:
    """Prefer measured deliveries, then receiver decisions, then policy observations."""
    ref, grade = entry
    # Keep ungraded adverse observations visible. Never compare provider and hop points.
    score = grade.score
    return (
        grade.status == "insufficient",
        {"provider": 1, "policy": 2}.get(grade.scope, 0),
        grade.status != "adverse",
        score is None,
        grade.scope == "message",
        score if score is not None else QUSCORE_MAX,
        ref,
    )


def signing_state(context: DeliveryContext, claims: list[DKIMSignature]) -> tuple[str, ...]:
    """Keep an unexamined message distinct from an unreported delivery."""
    if claims:
        return tuple(sorted({sig.verdict for sig in claims}))
    if context.message_sha256:
        return (context.dkim_examination,)
    return ("unreported",)


def signature_body_scope(sig: DKIMSignature, assessment: DKIMAssessment | None) -> str:
    """Qualify the declared body length using only this signature's linked assessment."""
    limit = sig.body_length_limit
    if assessment and assessment.eligible_for(sig):
        return _verified_body_scope(limit)
    declared = "no l= limit" if limit is None else f"l={limit}"
    return f"Body coverage unverified ({declared})."


def _verified_body_scope(limit: int | None) -> str:
    """An omitted length covers the canonicalized body, while zero covers no bytes."""
    if limit is None:
        return "Full canonicalized body covered (no l= limit)."
    if limit == 0:
        return "No body bytes covered (l=0)."
    return f"Body coverage limited to {limit} canonicalized bytes (l={limit})."


def has_bound_negotiation(row: Evidence) -> bool:
    """Conflicting, offered or incomplete parameters cannot establish SMTP protection."""
    if not isinstance(row.email, DeliveryContext) or not (session := row.email.transport):
        return False
    projection = row.protocol_version, row.cipher_suite, row.negotiated_group
    return all(
        (
            session.has_negotiation,
            row.evidence_type == "tls.negotiation",
            row.protocol == "tls",
            row.observation_type is ObservationType.NEGOTIATED,
            row.failure_category is None,
            projection == (session.tls, session.cipher, session.group),
        )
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
