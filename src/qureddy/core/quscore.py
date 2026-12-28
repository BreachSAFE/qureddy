# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared QuScore scale and TLS assessment from one probe plus endpoint leaf evidence."""

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING, Final, Literal

from pydantic import BaseModel, ConfigDict, computed_field

from qureddy.core._quscore_evidence import endpoint_leaf, issuer_points, selected_path
from qureddy.core._quscore_tables import compact_label
from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.ciphers import weak_cipher_family
from qureddy.core.pqc import is_pq_kem
from qureddy.core.quscore_factors import ScoreCategory as ScoreCategory  # noqa: PLC0414 -- score API
from qureddy.core.quscore_factors import ScoreFactor as ScoreFactor  # noqa: PLC0414 -- score API
from qureddy.core.quscore_factors import group_name
from qureddy.core.vocabulary import ObservationType, ProbeRole, StartTLSMode

if TYPE_CHECKING:
    from collections.abc import Sequence

    from qureddy.core.certificate import CertificateDetails
    from qureddy.core.models import Evidence

QUSCORE_MIN: Final[int] = 300
QUSCORE_MAX: Final[int] = 850
RATING_A_PLUS_MIN: Final[int] = 800
RATING_A_MIN: Final[int] = 750
RATING_B_MIN: Final[int] = 700
TLS_B_PLUS_MIN: Final[int] = 690
TLS_B_MIN: Final[int] = 650
RATING_C_MIN: Final[int] = 600
RATING_D_MIN: Final[int] = 450


class QuRating(StrEnum):
    """Letter grade rating (A+ to F)."""

    A_PLUS = "A+"
    A = "A"
    B_PLUS = "B+"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


def factor_total(factors: Sequence[ScoreFactor]) -> int:
    """Add measured contributions to the shared base before applying scope limits."""
    return QUSCORE_MIN + sum(factor.points for factor in factors)


def bounded_score(raw: int, ceiling: int = QUSCORE_MAX) -> int:
    """Apply both the scope ceiling and the absolute QuScore bounds."""
    return max(QUSCORE_MIN, min(raw, ceiling, QUSCORE_MAX))


def rating_from_score(score: int, *, tls: bool = False) -> QuRating:
    """Only the TLS rubric has an intermediate B+ band."""
    if score >= RATING_A_PLUS_MIN:
        return QuRating.A_PLUS
    if score >= RATING_A_MIN:
        return QuRating.A
    if tls and score >= TLS_B_PLUS_MIN:
        return QuRating.B_PLUS
    if score >= (TLS_B_MIN if tls else RATING_B_MIN):
        return QuRating.B
    if score >= RATING_C_MIN:
        return QuRating.C
    if score >= RATING_D_MIN:
        return QuRating.D
    return QuRating.F


type TLSScope = Literal["session", "tls_probe", "tls_offer"]


class QuScoreResult(BaseModel):
    """Keep the measured factors separate from endpoint-wide observations."""

    model_config = ConfigDict(frozen=True)
    method: Literal["quscore-tls-v2"]
    scope: TLSScope
    factors: tuple[ScoreFactor, ...]
    ceiling: int
    rating_description: str
    certificate_algorithm: str | None
    pq_groups_accepted: tuple[str, ...]
    protocols_offered: tuple[str, ...]
    weak_ciphers_found: tuple[str, ...]

    @property
    def limitation(self) -> str | None:
        """Surface an incomplete certificate or a grade limit to all renderers."""
        return self.rating_description if self.status != "assessed" else None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def status(self) -> Literal["provisional", "limited", "assessed"]:
        """Distinguish an ungraded subtotal from a graded path capped by policy."""
        if self.rating is None:
            return "provisional"
        return "limited" if self.raw_score > self.score else "assessed"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def raw_score(self) -> int:
        """Sum the signed contributions once, without an endpoint sweep bonus."""
        return factor_total(self.factors)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def score(self) -> int:
        """Keep the measured subtotal visible when a grade limit applies."""
        return bounded_score(self.raw_score, self.ceiling)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def rating(self) -> QuRating | None:
        """A missing endpoint leaf leaves a provisional subtotal."""
        return rating_from_score(self.score, tls=True) if self.certificate_algorithm else None


def _scope(row: Evidence) -> TLSScope:
    if row.observation_type is ObservationType.OFFERED:
        return "tls_offer"
    return "session" if row.probe_role is ProbeRole.HYBRID_READINESS else "tls_probe"


def _starttls_mode(row: Evidence) -> str | None:
    """Require a single registered upgrade on each observation in the sweep."""
    modes = [item.value for item in row.protocol_identifiers if item.namespace == "starttls"]
    return modes[0] if len(modes) == 1 and modes[0] in StartTLSMode else None


def _unsupported_upgrade(gap: Evidence, mode: str) -> bool:
    """A capability receipt covers no attempted protocol or failed connection."""
    return (
        gap.source == "qureddy.scanners.tls._legacy_findings"
        and (gap.runtime or "").startswith("openssl-legacy/")
        and gap.protocol_version is None
        and gap.probe_result is None
        and _starttls_mode(gap) == mode
        and gap.notes == (f"starttls:{mode} — starttls_unsupported_by_runtime",)
    )


def _redundant_helper(
    gaps: Sequence[Evidence], session: Evidence, checks: Sequence[Evidence]
) -> bool:
    """Only the primary runtime can supersede a local unsupported STARTTLS upgrade."""
    mode = _starttls_mode(session)
    if len(gaps) != 1 or not mode or not (session.runtime or "").startswith("openssl/"):
        return False
    return _unsupported_upgrade(gaps[0], mode) and all(
        row.runtime == session.runtime and _starttls_mode(row) == mode for row in checks
    )


def _confirmed_rejections(checks: Sequence[Evidence]) -> bool:
    """Require three actual rejections with a distinct evidence ID per version."""
    if any(row.observation_type is not ObservationType.NOT_OFFERED for row in checks):
        return False
    observations = {(row.id, row.protocol_version) for row in checks}
    versions = {version for _, version in observations}
    return versions == {"TLSv1", "TLSv1.1", "TLSv1.2"} and len(
        {source for source, _ in observations}
    ) == len(observations)


def _attributable(row: Evidence) -> bool:
    """Exclude untraceable observations and failures at either probe layer."""
    return (
        bool(row.id.strip())
        and row.failure_category is None
        and (row.probe_result is None or row.probe_result.failure_category is None)
    )


def _legacy_accepted(row: Evidence) -> bool:
    """One positive observation outweighs contradictory rejection records."""
    return row.protocol_version not in (None, "TLSv1.3") and row.observation_type in {
        ObservationType.OFFERED,
        ObservationType.NEGOTIATED,
        ObservationType.OBSERVED,
    }


def legacy_versions_rejected(session: Evidence, rows: Sequence[Evidence]) -> bool:
    """Verify older protocol rejection for the selected TLS 1.3 negotiation."""
    if not _attributable(session):
        return False
    checks: list[Evidence] = []
    gaps: list[Evidence] = []
    for row in rows:
        if _legacy_accepted(row):
            return False
        if row.evidence_type != "tls.legacy.protocol":
            continue
        if row.asset_id != session.asset_id or not _attributable(row):
            return False
        if row.observation_type is ObservationType.NOT_TESTABLE:
            gaps.append(row)
        else:
            checks.append(row)
    if not _confirmed_rejections(checks):
        return False
    return not gaps or _redundant_helper(gaps, session, checks)


def _qualified_exchange(row: Evidence) -> bool:
    """Require a recognized TLS 1.3 suite and the measured group behind the category."""
    group = classify_key_exchange(row.negotiated_group or "")
    return (
        row.protocol_version == "TLSv1.3"
        and row.cipher_suite
        in {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}
        and group is not None
        and group.nist_quantum_security_level in (3, 5)
        and row.nist_quantum_security_level == group.nist_quantum_security_level
    )


def _top_grade(row: Evidence, rows: Sequence[Evidence]) -> tuple[int, str]:
    if (
        compact_label(row.negotiated_group) != "MLKEM1024"
        or row.cipher_suite != "TLS_AES_256_GCM_SHA384"
    ):
        return RATING_A_PLUS_MIN - 1, "A+ requires pure ML-KEM-1024 and AES-256-GCM."
    if not legacy_versions_rejected(row, rows):
        return RATING_A_PLUS_MIN - 1, "A+ requires confirmed rejection of TLS 1.0, 1.1 and 1.2."
    return QUSCORE_MAX, "TLS 1.3 with ML-KEM-1024, AES-256-GCM and ML-DSA-87."


def _eligibility(
    row: Evidence, cert: CertificateDetails | None, rows: Sequence[Evidence], raw: int
) -> tuple[int, str]:
    """Apply restrictions to the chosen path, never to a better alternative probe."""
    if not cert:
        return QUSCORE_MAX, "No unambiguous endpoint leaf. Transport subtotal only."
    if row.observation_type is ObservationType.OFFERED:
        return QUSCORE_MAX, "Accepted TLS suite. Key exchange was not measured."
    if raw < TLS_B_PLUS_MIN:
        return QUSCORE_MAX, "Measured TLS parameters and endpoint leaf signature."
    if not _qualified_exchange(row):
        return TLS_B_PLUS_MIN - 1, "B+ requires TLS 1.3 with a category 3 or 5 exchange."
    if raw < RATING_A_MIN:
        return QUSCORE_MAX, "TLS 1.3 with a category 3 or 5 exchange."
    signatures = (row.handshake_signature, cert.public_key_algorithm, cert.signature_algorithm)
    if any(compact_label(name) != "MLDSA87" for name in signatures):
        return RATING_A_MIN - 1, "A requires ML-DSA-87 for the handshake, leaf key and issuer."
    if raw >= RATING_A_PLUS_MIN:
        return _top_grade(row, rows)
    return QUSCORE_MAX, "TLS 1.3 with ML-KEM and ML-DSA-87."


def _inventory(
    rows: Sequence[Evidence],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Retain other measured paths for exposure review without changing session points."""
    groups, protocols, weak = set(), set(), set()
    for row in rows:
        if row.failure_category or row.observation_type not in {
            ObservationType.NEGOTIATED,
            ObservationType.OFFERED,
        }:
            continue
        if (
            row.observation_type is ObservationType.NEGOTIATED
            and row.negotiated_group
            and is_pq_kem(row.negotiated_group)
        ):
            groups.add(group_name(row.negotiated_group))
        if row.protocol_version:
            protocols.add(row.protocol_version)
        if row.cipher_suite and (family := weak_cipher_family(row.cipher_suite)):
            weak.add(family)
    return tuple(sorted(groups)), tuple(sorted(protocols)), tuple(sorted(weak))


def calculate_quscore(evidence: Sequence[Evidence]) -> QuScoreResult | None:
    """Use canonical evidence IDs for scoring, strict replay and every export."""
    rows = [row for row in evidence if row.protocol == "tls" and row.email is None]
    if len({row.asset_id for row in rows}) != 1 or not (path := selected_path(rows)):
        return None
    row, factors = path
    cert = None
    label = None
    if leaf := endpoint_leaf(rows):
        cert, source, label = leaf
        factors += (
            ScoreFactor(
                category=ScoreCategory.CERTIFICATE,
                factor=f"Endpoint leaf issuer · {label}",
                points=issuer_points(cert, label),
                source=source,
            ),
        )
    ceiling, description = _eligibility(row, cert, rows, factor_total(factors))
    groups, protocols, weak = _inventory(rows)
    return QuScoreResult(
        method="quscore-tls-v2",
        scope=_scope(row),
        factors=factors,
        ceiling=ceiling,
        rating_description=description,
        certificate_algorithm=label,
        pq_groups_accepted=groups,
        protocols_offered=protocols,
        weak_ciphers_found=weak,
    )
