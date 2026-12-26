# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One observed X.509 issuer signature → attributed signature points.

RFC 5280 §§4.1.1.2 and 4.1.2.7 distinguish the issuer signature from the
subject key. Neither supplies a TLS CertificateVerify observation (#1448).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, computed_field

from ._quscore_tables import CERTIFICATE_POINTS
from .algorithm_profile import classify_signature_algorithm
from .quscore_factors import ScoreCategory, ScoreFactor
from .signatures import classify_pqc_signature
from .vocabulary import ObservationType

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .models import Evidence


class CertificateScore(BaseModel):
    """Issuer-signature points have their own scale. Endpoint fields stay ungraded."""

    model_config = ConfigDict(frozen=True)
    method: Literal["certificate-v1"]
    scope: Literal["certificate"] = "certificate"
    certificate_algorithm: str | None
    factors: list[ScoreFactor]
    raw_score: None = None
    score: None = None
    rating: None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def certificate_max(self) -> int:
        """Use the same weight table as the signature factor on a live endpoint."""
        return max(CERTIFICATE_POINTS.values())

    @computed_field  # type: ignore[prop-decorator]
    @property
    def certificate_points(self) -> int | None:
        """An observed zero and an unweighted algorithm have different meanings."""
        return self.factors[0].points if self.factors else None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def status(self) -> Literal["limited", "insufficient"]:
        """The certificate alone can support at most a signature assessment."""
        return "limited" if self.factors else "insufficient"

    @property
    def signature_points_label(self) -> str:
        """Display the signature scale without introducing a second letter grade."""
        if self.certificate_points is None:
            return "Unrated"
        return f"{self.certificate_points}/{self.certificate_max}"

    @property
    def limitation(self) -> str:
        """Identify missing measurements without assuming that they failed."""
        boundary = "TLS and trust paths were not assessed."
        if self.certificate_points is not None:
            return boundary
        if self.certificate_algorithm:
            return f"No supported weight for the issuer signature and known signer data. {boundary}"
        return f"Signature points require one certificate with a known issuer signature. {boundary}"

    @property
    def reason(self) -> str:
        """Preserve the measured subtotal in outputs with only a reason column."""
        if self.certificate_points is None:
            return self.limitation
        return f"Issuer signature {self.signature_points_label}. {self.limitation}"

    def metadata(self) -> dict[str, str | int]:
        """Keep signature points out of the endpoint score and risk fields."""
        data: dict[str, str | int] = {
            "quscore_method": self.method,
            "quscore_scope": self.scope,
            "quscore_status": self.status,
            "quscore_certificate_max": self.certificate_max,
        }
        if self.certificate_algorithm:
            data["quscore_certificate_algorithm"] = self.certificate_algorithm
        if self.certificate_points is not None:
            data["quscore_certificate_points"] = self.certificate_points
        return data


def signature_label(signature: str, signer_bits: int | None) -> str | None:
    """Never infer an issuer's key size from the digest or a different subject's key."""
    if pq := classify_pqc_signature(signature):
        label = pq[0]
    elif signer_bits and (profile := classify_signature_algorithm(signature)):
        label = f"{profile.family}-{signer_bits}"
    else:
        return None
    return label if label in CERTIFICATE_POINTS else None


def score_certificate(evidence: Sequence[Evidence]) -> CertificateScore:
    """Avoid assigning one certificate's signature to an entire directory or bundle."""
    row = evidence[0] if len(evidence) == 1 else None
    if (
        row is None
        or row.protocol != "cert"
        or row.evidence_type != "tls.cert.signature"
        or row.observation_type != ObservationType.OBSERVED
        or row.failure_category is not None
        or (cert := row.certificate_record) is None
    ):
        return CertificateScore(method="certificate-v1", certificate_algorithm=None, factors=[])
    signature = cert.signature_algorithm
    factors = []
    if label := signature_label(signature, cert.verified_signer_bits):
        factors.append(
            ScoreFactor(
                category=ScoreCategory.CERTIFICATE,
                factor=label,
                points=CERTIFICATE_POINTS[label],
                source=row.id,
            )
        )
    return CertificateScore(
        method="certificate-v1", certificate_algorithm=signature, factors=factors
    )
