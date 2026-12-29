# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One scored transport and its endpoint context for Rich, Markdown and CBOM reports."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.quscore import (
    QUSCORE_MAX,
    QUSCORE_MIN,
    ScoreCategory,
    path_protection,
    tls_fallback,
)
from qureddy.core.vocabulary import AxisStatus, ObservationType

if TYPE_CHECKING:
    from collections.abc import Iterator

    from qureddy.core.models import Evidence, ScanResult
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


def _highlights(result: ScanResult, score: QuScoreResult, path: Evidence) -> str:
    """Emphasize measured strengths on the selected path independently of its grade."""
    categories = []
    if path.observation_type is ObservationType.NEGOTIATED:
        if path_protection(path) in {"Hybrid", "Post-quantum"}:
            categories.append(ScoreCategory.PQ_KEX.value)
        if path.protocol_version == "TLSv1.3":
            categories.append(ScoreCategory.PROTOCOL.value)
            if path.cipher_suite == "TLS_AES_256_GCM_SHA384":
                categories.append(ScoreCategory.CIPHER.value)
    leaf = next((f.source for f in score.factors if f.category is ScoreCategory.CERTIFICATE), None)
    if leaf and any(
        row.evidence_id == leaf
        and row.role == "certificate_issuer"
        and row.status == "post_quantum"
        for row in result.summary.signature_exposure
    ):
        categories.append(ScoreCategory.CERTIFICATE.value)
    return ",".join(categories)


def tls_trust(result: ScanResult) -> dict[str, str]:
    """Project the recorded certificate check independently of the scored handshake."""
    checks = [row for row in result.evidence if row.tls_reference_name]
    if len(checks) != 1:
        return {}
    leaf = checks[0]
    fields = {"source": leaf.id, "reference": str(leaf.tls_reference_name)}
    if leaf.tls_chain_error is not None:
        fields["chain_error"] = str(leaf.tls_chain_error)
    if leaf.tls_name_matches is not None:
        fields["name"] = "match" if leaf.tls_name_matches else "mismatch"
    return fields


def tls_details(result: ScanResult, score: QuScoreResult) -> dict[str, str]:
    """Resolve the scored evidence ID even when the primary negotiation failed."""
    source = score.path_source
    path = next((row for row in result.evidence if row.id == source), None)
    if path is None:
        raise ValueError("TLS assessment lacks its scored transport observation")
    status, detail, witness = tls_fallback(result.evidence, result.findings)
    fallback = _UNKNOWN
    if status is AxisStatus.ACTION_NEEDED:
        name = "TLS 1.0" if detail == "TLSv1" else (detail or "Classical").replace("TLSv", "TLS ")
        fallback = f"{name} accepted"
    elif status is AxisStatus.ACCEPTABLE:
        fallback = f"{detail} alone rejected" if detail else "Classical control rejected"
    highlights = _highlights(result, score, path)
    return {
        **({"highlights": highlights} if highlights else {}),
        "protocol": (path.protocol_version or _UNKNOWN).replace("TLSv", "TLS ", 1),
        "protection": path_protection(path) or _UNKNOWN,
        "fallback": fallback,
        "fallback_status": status.value,
        **({"fallback_source": witness} if witness else {}),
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
