# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One message → DKIM assessments joined by evidence ID → strongest single signature.

Eligible passes earn method, From and body points on their own evidence.
A known adverse outcome contributes an explanation at zero. Inconclusive
observations remain unscored. Both cases retain their original findings.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.email import DNS_DKIM_SOURCE, OFFLINE_DKIM_SOURCE, DKIMSignature
from qureddy.core.email_policy import DeliveryContext, signing_policy
from qureddy.core.quscore_factors import ScoreCategory, ScoreFactor

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from qureddy.core.email import DKIMAssessment
    from qureddy.core.models import Evidence


def _covered_parts(sig: DKIMSignature, source: str) -> list[ScoreFactor]:
    """Credit only the signed identity and body on this eligible signature."""
    factors = []
    if sig.from_domain_match and any(header.lower() == "from" for header in sig.signed_headers):
        factors.append(
            ScoreFactor(
                category=ScoreCategory.DKIM,
                factor="Signed From domain matches the signer exactly",
                points=20,
                source=source,
            )
        )
    # A zero l= limit covers zero body octets (RFC 6376 §3.5).
    if sig.body_length_limit is None:
        factors.append(
            ScoreFactor(
                category=ScoreCategory.DKIM,
                factor="Full canonicalized body covered (no l= limit)",
                points=10,
                source=source,
            )
        )
    return factors


def _limitation(sig: DKIMSignature, assessment: DKIMAssessment) -> str | None:
    """Keep the verifier's outcome separate from the reason credit was withheld."""
    if assessment.policy == "prohibited":
        return "method or key prohibited"
    if assessment.verdict == "fail":
        return sig.reason or "verification failed"
    if assessment.policy == "below_recommendation":
        return "key below recommendation"
    if sig.expiry == "expired":
        return "expired at verification"
    return None


def _method_factor(item: Evidence, sig: DKIMSignature, limitation: str | None) -> ScoreFactor:
    """Distinguish a saved verdict from a supplied-key result, even at zero points."""
    origin = {OFFLINE_DKIM_SOURCE: "Supplied key", DNS_DKIM_SOURCE: "DNS"}.get(item.source, "Saved")
    label = f"{origin} DKIM {sig.verdict} · {sig.signature_algorithm}"
    if key := sig.public_key:
        label += f" · {key.algorithm}-{key.bits}"
    return ScoreFactor(
        category=ScoreCategory.SIGNATURE,
        factor=f"{label} · {limitation}" if limitation else label,
        points=0 if limitation else 20,
        source=item.id,
    )


def _one_signature(
    item: Evidence, sig: DKIMSignature, assessment: DKIMAssessment
) -> list[ScoreFactor]:
    """Only a confirmed limitation can justify zero points for an ineligible pass."""
    if sig.verified is None or sig.reason == "no_key" or sig.verdict != assessment.verdict:
        return []
    if assessment.eligible_for(sig):
        return [_method_factor(item, sig, None), *_covered_parts(sig, item.id)]
    if reason := _limitation(sig, assessment):
        return [_method_factor(item, sig, reason)]
    return []


def _candidate(item: Evidence, assessment: DKIMAssessment | None) -> list[ScoreFactor]:
    """The delivery context can establish an unsigned message, never a signature pass."""
    data = item.email
    if isinstance(data, DKIMSignature) and assessment is not None:
        return _one_signature(item, data, assessment)
    if isinstance(data, DeliveryContext) and data.dkim_examination == "unsigned":
        return [
            ScoreFactor(
                category=ScoreCategory.DKIM,
                factor="Examined message was unsigned",
                points=0,
                source=item.id,
            )
        ]
    return []


def _rank(parts: list[ScoreFactor]) -> tuple[int, str]:
    """All factors for a candidate refer to the same canonical evidence ID."""
    return sum(part.points for part in parts), parts[0].source or ""


def signature_factors(
    evidence: Sequence[Evidence], assessments: Mapping[str, DKIMAssessment]
) -> list[ScoreFactor]:
    """Select the highest scoring signature and break ties by stable evidence ID."""
    candidates = (
        parts for item in evidence if (parts := _candidate(item, assessments.get(item.id)))
    )
    return max(candidates, key=_rank, default=[])


def declared_factors(signatures: tuple[Evidence, ...]) -> list[ScoreFactor]:
    """Grade a recognized declaration only when verification supplied no factors."""
    rows = []
    for row in signatures:
        sig = row.email
        if not isinstance(sig, DKIMSignature):
            continue
        if sig.signature_algorithm not in {"rsa-sha1", "rsa-sha256", "ed25519-sha256"}:
            continue
        policy, _ = signing_policy(sig.signature_algorithm, sig.public_key)
        weak = policy in {"prohibited", "below_recommendation"}
        points = 0 if weak or sig.verdict == "fail" else 10
        label = f"Declared DKIM {sig.signature_algorithm} · {sig.reason or sig.verdict}"
        if weak:
            label += f" · {policy}"
        rows.append(
            ScoreFactor(
                category=ScoreCategory.DECLARATION, factor=label, points=points, source=row.id
            )
        )
    return [min(rows, key=lambda f: (f.points, f.source or ""))] if rows else []


def mime_factors(row: Evidence, context: DeliveryContext) -> list[ScoreFactor]:
    """An outer digest declaration carries its own warning, never verification credit."""
    if not context.declared_mime_digest:
        return []
    return [
        ScoreFactor(
            category=ScoreCategory.DECLARATION,
            factor=f"Declared MIME {context.declared_mime_digest} · unverified",
            points=0,
            source=row.id,
        )
    ]
