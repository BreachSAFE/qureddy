# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Select one measured TLS path and an independently observed endpoint leaf."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core._quscore_certificate import signature_label
from qureddy.core._quscore_tables import (
    CERTIFICATE_POINTS,
    PROTOCOL_POINTS,
    TLS13_SUITES,
    TLS_FALLBACK_PENALTY,
)
from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.certificate_strength import weak_signature_digest
from qureddy.core.protocol_identifiers import tls_group_name
from qureddy.core.quscore_factors import (
    ScoreCategory,
    ScoreFactor,
    group_name,
    negotiated_factors,
    parameter_factors,
)
from qureddy.core.vocabulary import ObservationType, ProbeRole

if TYPE_CHECKING:
    from collections.abc import Sequence

    from qureddy.core.certificate import CertificateDetails
    from qureddy.core.models import Evidence


def attributable(row: Evidence) -> bool:
    """Exclude untraceable observations and failures at either probe layer."""
    return (
        bool(row.id.strip())
        and row.failure_category is None
        and (row.probe_result is None or row.probe_result.failure_category is None)
    )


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


def _complete_tls13(row: Evidence) -> bool:
    """Only a successful TLS handshake can demonstrate a second working path."""
    return (
        row.protocol == "tls"
        and row.email is None
        and row.evidence_type == "tls.negotiation"
        and row.observation_type is ObservationType.NEGOTIATED
        and row.protocol_version == "TLSv1.3"
        and row.cipher_suite in TLS13_SUITES
        and attributable(row)
        and row.return_code in (None, 0)
        and (row.probe_result is None or row.probe_result.return_code == 0)
    )


def classical_tls13(rows: Sequence[Evidence]) -> Evidence | None:
    """Prefer the dedicated control when several handshakes used classical groups."""
    return min(
        (
            row
            for row in rows
            if _complete_tls13(row)
            and tls_group_name(row.negotiated_group or "")
            and path_protection(row) == "Classical"
        ),
        key=lambda row: (row.probe_role is not ProbeRole.CLASSICAL_CONTROL, row.id),
        default=None,
    )


def fallback_factor(path: Evidence, rows: Sequence[Evidence]) -> ScoreFactor | None:
    """A classical session alone earns no second penalty for being classical."""
    if not _complete_tls13(path) or path_protection(path) not in {"Hybrid", "Post-quantum"}:
        return None
    witness = classical_tls13(rows)
    if not witness or witness.asset_id != path.asset_id or witness.id == path.id:
        return None
    return ScoreFactor(
        category=ScoreCategory.EXPOSURE,
        factor=f"Standalone {group_name(witness.negotiated_group)} accepted",
        points=TLS_FALLBACK_PENALTY,
        source=witness.id,
    )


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
        and cert.signature_algorithm.strip().upper() not in {"", "UNKNOWN"}
        and (cert.chain is None or cert.chain.wire_index == 0)
    )


def endpoint_leaf(rows: Sequence[Evidence]) -> tuple[CertificateDetails, str, str] | None:
    """An independent fetch only supports credit for one unambiguous leaf."""
    certificates = [
        (cert, row.id)
        for row in rows
        if row.id
        and not row.failure_category
        and row.evidence_type == "tls.cert.signature"
        and row.observation_type is ObservationType.OBSERVED
        and (cert := row.certificate)
        and cert.input_kind is None
    ]
    leaves = [(cert, source) for cert, source in certificates if _observed_leaf(cert)]
    if len({cert for cert, _ in leaves}) != 1:
        return None
    leaf, source = min(leaves, key=lambda item: item[1])
    issuers = [cert.pem for cert, _ in certificates if cert.pem]
    label = signature_label(leaf.signature_algorithm, leaf.pem, issuers)
    return (leaf, source, label) if label else None


def issuer_points(cert: CertificateDetails, label: str) -> int:
    """Apply the issuer weight after checking the signature digest."""
    if weak_signature_digest(cert.signature_algorithm, cert.signature_hash):
        return 0
    return CERTIFICATE_POINTS.get(label.upper(), 0)
