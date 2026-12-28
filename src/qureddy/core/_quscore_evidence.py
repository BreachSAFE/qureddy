# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Select one measured TLS path and an independently observed endpoint leaf."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core._quscore_tables import CERTIFICATE_POINTS, PROTOCOL_POINTS
from qureddy.core.algorithm_profile import classify_signature_algorithm
from qureddy.core.certificate_strength import weak_signature_digest
from qureddy.core.quscore_factors import ScoreCategory, negotiated_factors, parameter_factors
from qureddy.core.vocabulary import ObservationType, ProbeRole

if TYPE_CHECKING:
    from collections.abc import Sequence

    from qureddy.core.certificate import CertificateDetails
    from qureddy.core.models import Evidence
    from qureddy.core.quscore_factors import ScoreFactor


def _transport(row: Evidence) -> tuple[ScoreFactor, ...]:
    """Older TLS collectors record accepted suites, without a negotiated group."""
    if row.failure_category or not row.id or not row.asset_id or not row.cipher_suite:
        return ()
    if row.protocol_version not in PROTOCOL_POINTS:
        return ()
    if row.evidence_type == "tls.legacy.cipher" and row.observation_type is ObservationType.OFFERED:
        if row.protocol_version == "TLSv1.3":
            return ()
        return parameter_factors(row.id, row.protocol_version, row.cipher_suite, None, offered=True)
    return negotiated_factors(row)


def selected_path(rows: Sequence[Evidence]) -> tuple[Evidence, tuple[ScoreFactor, ...]] | None:
    """Prefer the primary negotiation. Rank whole alternatives without splicing probes."""
    candidates = []
    for row in rows:
        factors = _transport(row)
        roles = {f.category for f in factors}
        if ScoreCategory.CIPHER not in roles:
            continue
        negotiated = row.observation_type is ObservationType.NEGOTIATED
        if negotiated and row.protocol_version == "TLSv1.3" and ScoreCategory.PQ_KEX not in roles:
            continue
        primary = row.probe_role is ProbeRole.HYBRID_READINESS
        rank = (negotiated, primary, sum(f.points for f in factors), row.id)
        candidates.append((rank, row, factors))
    if not candidates:
        return None
    _, source, selected = max(candidates, key=lambda candidate: candidate[0])
    return source, selected


def _observed_leaf(cert: CertificateDetails) -> bool:
    """A certificate in the first wire position still needs an explicit leaf role."""
    return (
        cert.certificate_role == "leaf"
        and not cert.is_ca
        and cert.usage_readable is not False
        and cert.input_kind is None
        and bool(cert.signature_algorithm.strip())
        and (cert.chain is None or cert.chain.wire_index == 0)
    )


def endpoint_leaf(rows: Sequence[Evidence]) -> tuple[CertificateDetails, str] | None:
    """An independent fetch only supports credit for one unambiguous leaf."""
    leaves = [
        (cert, row.id)
        for row in rows
        if row.id
        and not row.failure_category
        and row.evidence_type == "tls.cert.signature"
        and row.observation_type is ObservationType.OBSERVED
        and (cert := row.certificate)
        and _observed_leaf(cert)
    ]
    if len({cert for cert, _ in leaves}) != 1:
        return None
    return min(leaves, key=lambda item: item[1])


def issuer_points(cert: CertificateDetails) -> int:
    """A signature identifies its family. Its digest cannot establish issuer key size."""
    name = cert.signature_algorithm
    profile = classify_signature_algorithm(name)
    if not profile or weak_signature_digest(name, cert.signature_hash):
        return 0
    label = profile.parameter_set_identifier or profile.family or ""
    return CERTIFICATE_POINTS.get(label, 0)
