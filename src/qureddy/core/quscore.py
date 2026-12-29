# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""TLS assessment: selected transport + endpoint leaf + observed exposure → grade."""

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING, Final, Literal

from pydantic import BaseModel, ConfigDict, computed_field

from qureddy.core._quscore_evidence import endpoint_leaf, issuer_points, selected_path
from qureddy.core._quscore_tables import (
    PROTOCOL_POINTS,
    TLS_DEPRECATED_PENALTY,
    TLS_KEX_PENALTY,
    TLS_WEAK_PENALTY,
    compact_label,
)
from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.ciphers import weak_cipher_family
from qureddy.core.pqc import is_pq_kem
from qureddy.core.protocol_identifiers import tls_group_name
from qureddy.core.quscore_factors import ScoreCategory as ScoreCategory  # noqa: PLC0414 -- score API
from qureddy.core.quscore_factors import ScoreFactor as ScoreFactor  # noqa: PLC0414 -- score API
from qureddy.core.quscore_factors import group_name
from qureddy.core.tls_cipher_suites import cipher_suite_identity
from qureddy.core.tls_kex_policy import tls12_key_exchange_policy
from qureddy.core.vocabulary import AxisStatus, ObservationType, ProbeRole, StartTLSMode

if TYPE_CHECKING:
    from collections.abc import Sequence

    from qureddy.core.certificate import CertificateDetails
    from qureddy.core.models import Evidence, Finding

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


def _path_cipher(factors: Sequence[ScoreFactor]) -> ScoreFactor:
    """Only the selected transport owns a cipher factor."""
    for factor in factors:
        if factor.category is ScoreCategory.CIPHER:
            return factor
    raise ValueError("TLS assessment requires a scored cipher")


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
    def path_source(self) -> str | None:
        """The cipher identifies one scored transport. Leaf evidence may span several."""
        return _path_cipher(self.factors).source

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


def path_protection(row: Evidence) -> str | None:
    """Classify only a measured group. An offer cannot establish a negotiation."""
    if row.observation_type is not ObservationType.NEGOTIATED or not row.negotiated_group:
        return None
    profile = classify_key_exchange(row.negotiated_group)
    if profile is None:
        return None
    if profile.is_hybrid:
        return "Hybrid"
    if profile.primitive == "kem":
        return "Post-quantum"
    return "Classical" if profile.nist_quantum_security_level == 0 else None


def tls_fallback(
    evidence: Sequence[Evidence], findings: Sequence[Finding]
) -> tuple[AxisStatus, str | None, str | None]:
    """TLS evidence → downgrade axis, group or protocol, and its source ID.

    Acceptance on any measured path outranks rejection of a single control.
    A timeout or a session without a control leaves fallback unknown.
    """
    control = None
    legacy = None
    for row in evidence:
        if row.protocol != "tls" or row.email is not None or not _attributable(row):
            continue
        if path_protection(row) == "Classical":
            return AxisStatus.ACTION_NEEDED, row.negotiated_group, row.id
        if row.evidence_type == "tls.legacy.cipher" and row.cipher_suite and _legacy_accepted(row):
            legacy = legacy or row
        if (
            row.probe_role is ProbeRole.CLASSICAL_CONTROL
            and row.observation_type is ObservationType.NOT_OFFERED
            and (group := tls_group_name(row.expected_group or ""))
        ):
            control = (group_name(group), row.id)
    if legacy:
        return AxisStatus.ACTION_NEEDED, legacy.protocol_version, legacy.id
    if control:
        return AxisStatus.ACCEPTABLE, *control
    if any(f.finding_type == "tls.kex.classical_control_rejected" for f in findings):
        return AxisStatus.ACCEPTABLE, None, None
    return AxisStatus.UNKNOWN, None, None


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


def negotiated_pq_groups(rows: Sequence[Evidence]) -> dict[str, Evidence]:
    """Keep the first successful observation per PQ group for inventory and provenance."""
    groups: dict[str, Evidence] = {}
    for row in rows:
        if (
            row.protocol == "tls"
            and row.email is None
            and _attributable(row)
            and row.observation_type is ObservationType.NEGOTIATED
            and row.negotiated_group
            and is_pq_kem(row.negotiated_group)
        ):
            groups.setdefault(group_name(row.negotiated_group), row)
    return groups


def _inventory(
    rows: Sequence[Evidence],
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Retain all measured paths, including those without an endpoint penalty."""
    groups = negotiated_pq_groups(rows)
    protocols, weak = set(), set()
    for row in rows:
        if row.failure_category or row.observation_type not in {
            ObservationType.NEGOTIATED,
            ObservationType.OFFERED,
        }:
            continue
        if row.protocol_version:
            protocols.add(row.protocol_version)
        if row.cipher_suite and (family := weak_cipher_family(row.cipher_suite)):
            weak.add(family)
    return tuple(sorted(groups)), tuple(sorted(protocols)), tuple(sorted(weak))


def _exposure_sources(rows: Sequence[Evidence]) -> dict[ScoreCategory, tuple[str, str]]:
    """One stable supporting observation per category, independent of sweep order."""
    sources: dict[ScoreCategory, tuple[str, str]] = {}
    for row in sorted(rows, key=lambda item: item.id):
        if row.protocol != "tls" or row.email is not None or not _attributable(row):
            continue
        if row.protocol_version not in PROTOCOL_POINTS or not _legacy_accepted(row):
            continue
        if (row.evidence_type, row.observation_type) not in {
            ("tls.legacy.protocol", ObservationType.OFFERED),
            ("tls.legacy.cipher", ObservationType.OFFERED),
            ("tls.negotiation", ObservationType.NEGOTIATED),
        }:
            continue
        if row.protocol_version in {"TLSv1", "TLSv1.1", "SSLv3"}:
            sources.setdefault(ScoreCategory.PROTOCOL, ("Deprecated TLS accepted", row.id))
        if row.evidence_type == "tls.legacy.protocol" or not row.cipher_suite:
            continue
        name, identifiers = cipher_suite_identity(row.cipher_suite)
        if identifiers and (family := weak_cipher_family(name)):
            label = "Triple DES" if family == "3DES" else family
            sources.setdefault(ScoreCategory.CIPHER, (f"{label} accepted", row.id))
        if row.protocol_version == "TLSv1.2" and (policy := tls12_key_exchange_policy(name)):
            sources.setdefault(
                ScoreCategory.PQ_KEX, (f"TLS 1.2 {policy.construction} accepted", row.id)
            )
    return sources


def apply_tls_exposure(
    factors: tuple[ScoreFactor, ...], rows: Sequence[Evidence]
) -> tuple[ScoreFactor, ...]:
    """Apply each category once, replacing any existing path-level charge."""
    sources = _exposure_sources(rows)
    result = list(factors)
    for points, category in (
        (TLS_DEPRECATED_PENALTY, ScoreCategory.PROTOCOL),
        (TLS_WEAK_PENALTY, ScoreCategory.CIPHER),
        (TLS_KEX_PENALTY, ScoreCategory.PQ_KEX),
    ):
        if category not in sources:
            continue
        label, source = sources[category]
        for i, factor in enumerate(result):
            if factor.category is category and factor.points < 0:
                result[i] = factor.model_copy(update={"points": points})
                break
        else:
            result.append(
                ScoreFactor(
                    category=ScoreCategory.EXPOSURE, factor=label, points=points, source=source
                )
            )
    return tuple(result)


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
    factors = apply_tls_exposure(factors, rows)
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
