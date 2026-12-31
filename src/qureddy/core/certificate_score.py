# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One X.509 certificate → four role-specific factors → one scoped assessment."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, computed_field

from .certificate_strength import issuer_credit, subject_credit
from .certificate_usage import usage_assessment
from .quscore import (
    QUSCORE_MAX,
    RATING_A_PLUS_MIN,
    RATING_D_MIN,
    QuRating,
    bounded_score,
    factor_total,
    rating_from_score,
)
from .quscore_factors import ScoreCategory, ScoreFactor
from .vocabulary import ObservationType

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .certificate import CertificateDetails
    from .models import Evidence

_LIMIT = "Certificate only. TLS and trust paths were not assessed."
_LABELS = {
    ScoreCategory.SUBJECT_KEY: "Subject key",
    ScoreCategory.ISSUER_SIGNATURE: "Issuer signature",
    ScoreCategory.KEY_USAGE: "Key usage",
    ScoreCategory.VALIDITY: "Validity",
}


class CertificateScore(BaseModel):
    """A single grade with auditable contributions, independent of handshake evidence."""

    model_config = ConfigDict(frozen=True)
    method: Literal["certificate-v2"]
    scope: Literal["certificate"] = "certificate"
    purpose: str
    status: Literal["assessed", "adverse", "limited", "insufficient"]
    ceiling: int
    factors: list[ScoreFactor]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def raw_score(self) -> int | None:
        """Unknown evidence never contributes an implicit zero."""
        return None if self.status == "insufficient" else factor_total(self.factors)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def score(self) -> int | None:
        """Apply the certificate policy ceiling before computing the rating."""
        return bounded_score(raw, self.ceiling) if (raw := self.raw_score) is not None else None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rating(self) -> QuRating | None:
        """Use the shared bands for a supported grade."""
        return rating_from_score(value) if (value := self.score) is not None else None

    @property
    def reason(self) -> str:
        """Keep the scope and any missing or failed check visible in flat exports."""
        details = []
        if not self.factors:
            details.append("Requires one readable certificate in a single file.")
        elif self.status == "insufficient":
            details.append(f"Unrated {self._missing_labels()}.")
        if self.status == "limited":
            details.append("Issuer key size unknown. Family credit only.")
        if self.ceiling < RATING_D_MIN:
            failures = ", ".join(_LABELS[f.category].lower() for f in self.factors if not f.points)
            details.append(f"Failed {failures}. Ceiling {self.ceiling}.")
        elif self.score != self.raw_score:
            details.append(
                f"A+ requires category 5 for both key and signature. Ceiling {self.ceiling}."
            )
        return " ".join([*details, _LIMIT])

    def _missing_labels(self) -> str:
        """List missing measurements in the same order as the factor table."""
        observed = {f.category for f in self.factors}
        return ", ".join(v.lower() for k, v in _LABELS.items() if k not in observed)

    def metadata(self) -> dict[str, str | int]:
        """Flatten once for CBOM, CSV and finding-oriented integrations."""
        data: dict[str, str | int] = {
            "quscore_method": self.method,
            "quscore_scope": self.scope,
            "quscore_status": self.status,
            "quscore_purpose": self.purpose,
            "quscore_ceiling": self.ceiling,
        }
        data.update({f"quscore_{f.category}_points": f.points for f in self.factors})
        return data


def _validity(cert: CertificateDetails, at: datetime) -> tuple[str, int | None]:
    """RFC 5280 §4.1.2.5 includes both endpoints of the validity interval."""
    if not cert.not_valid_before or not cert.not_valid_after:
        return "Missing dates", None
    try:
        start = datetime.fromisoformat(cert.not_valid_before)
        end = datetime.fromisoformat(cert.not_valid_after)
        if start > end:
            return "Invalid interval", 0
        if at < start:
            return "Not yet valid", 0
        if at > end:
            return "Expired", 0
    except ValueError, TypeError:
        return "Unusable dates", None
    return "Within validity period at scan time", 100


def _factor(category: ScoreCategory, label: str, points: int, source: str) -> ScoreFactor:
    """Bind each contribution to its serialized certificate observation."""
    return ScoreFactor(
        category=category, factor=f"{_LABELS[category]} · {label}", points=points, source=source
    )


def _assessment_limits(
    factors: Sequence[ScoreFactor], *, limited: bool, top_tier: bool
) -> tuple[Literal["assessed", "adverse", "limited", "insufficient"], int]:
    """A known failure still caps an incomplete assessment."""
    adverse = any(f.points == 0 for f in factors)
    ceiling = QUSCORE_MAX if top_tier else RATING_A_PLUS_MIN - 1
    if adverse:
        ceiling = RATING_D_MIN - 1
    if len(factors) != len(_LABELS):
        return "insufficient", ceiling
    if adverse:
        return "adverse", ceiling
    return ("limited" if limited else "assessed"), ceiling


def assess_certificate(
    cert: CertificateDetails | None, source: str, at: datetime
) -> CertificateScore:
    """Evaluate only reproducible public facts at the recorded scan time."""
    if cert is None or cert.input_kind == "directory":
        return CertificateScore(
            method="certificate-v2",
            purpose="Unknown",
            status="insufficient",
            ceiling=QUSCORE_MAX,
            factors=[],
        )
    purpose, usage, detail = usage_assessment(cert)
    issuer, signature, limited = issuer_credit(cert)
    subject, key = subject_credit(cert)
    checks = {
        ScoreCategory.SUBJECT_KEY: (subject, key),
        ScoreCategory.ISSUER_SIGNATURE: (issuer, signature),
        ScoreCategory.KEY_USAGE: (detail, {"pass": 100, "fail": 0}.get(usage)),
        ScoreCategory.VALIDITY: _validity(cert, at),
    }
    factors = [_factor(k, label, n, source) for k, (label, n) in checks.items() if n is not None]
    status, ceiling = _assessment_limits(
        factors, limited=limited, top_tier=(key, signature) == (200, 150)
    )
    return CertificateScore(
        method="certificate-v2", purpose=purpose, status=status, ceiling=ceiling, factors=factors
    )


def score_certificate(evidence: Sequence[Evidence], at: datetime) -> CertificateScore:
    """Never assign a leaf's grade to an entire directory or bundle."""
    row = evidence[0] if len(evidence) == 1 else None
    if (
        row is None
        or row.protocol != "cert"
        or row.evidence_type != "tls.cert.signature"
        or row.observation_type != ObservationType.OBSERVED
        or row.failure_category is not None
    ):
        return assess_certificate(None, "", at)
    return assess_certificate(row.certificate, row.id, at)
