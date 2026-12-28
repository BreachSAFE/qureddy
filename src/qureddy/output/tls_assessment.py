# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One scored transport and its endpoint context for Rich, Markdown and CBOM reports."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.quscore import (
    QUSCORE_MAX,
    QUSCORE_MIN,
    ScoreCategory,
    fallback_exposure,
    path_protection,
)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from qureddy.core.models import ScanResult
    from qureddy.core.quscore import QuScoreResult

TLS_SCOPES = {
    "session": "TLS session",
    "tls_probe": "Alternate TLS probe",
    "tls_offer": "TLS offer",
}
_UNKNOWN = "Not determined"
_CATEGORIES = {
    ScoreCategory.PQ_KEX: "Key exchange",
    ScoreCategory.PROTOCOL: "Protocol",
    ScoreCategory.CIPHER: "Cipher",
    ScoreCategory.EXPOSURE: "Exposure",
    ScoreCategory.CERTIFICATE: "Certificate",
}


def tls_details(result: ScanResult, score: QuScoreResult) -> dict[str, str]:
    """Resolve the scored evidence ID even when the primary negotiation failed."""
    source = score.path_source
    path = next((row for row in result.evidence if row.id == source), None)
    if path is None:
        raise ValueError("TLS assessment lacks its scored transport observation")
    return {
        "protocol": (path.protocol_version or _UNKNOWN).replace("TLSv", "TLS ", 1),
        "protection": path_protection(path) or _UNKNOWN,
        "fallback": fallback_exposure(result) or _UNKNOWN,
        "issuer": score.certificate_algorithm or _UNKNOWN,
        "raw": str(score.raw_score),
    }


def score_bar(score: QuScoreResult, width: int = 28) -> str:
    """Display the same published 300 to 850 scale as the document converter."""
    filled = round(width * (score.score - QUSCORE_MIN) / (QUSCORE_MAX - QUSCORE_MIN))
    return "█" * filled + "░" * (width - filled)


def breakdown(score: QuScoreResult) -> Iterator[tuple[str, str, str, str | None]]:
    """Retain signed penalties, zero credits and evidence IDs in their original order."""
    yield "Base", "", str(QUSCORE_MIN), None
    for factor in score.factors:
        yield _CATEGORIES[factor.category], factor.factor, f"{factor.points:+d}", factor.source
    if score.raw_score != score.score:
        yield "Raw score", "", str(score.raw_score), None
        yield "Ceiling" if score.raw_score > score.score else "Floor", "", str(score.score), None
    yield "Subtotal" if score.rating is None else "Total", "", str(score.score), None
