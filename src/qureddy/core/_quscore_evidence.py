# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Select one measured TLS path and an independently observed endpoint leaf."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core._quscore_certificate import signature_label
from qureddy.core._quscore_tables import (
    CERTIFICATE_POINTS,
    PROTOCOL_POINTS,
    TLS_FALLBACK_PENALTY,
)
from qureddy.core.algorithm_profile import classify_key_exchange
from qureddy.core.certificate_strength import weak_signature_digest
from qureddy.core.protocol_identifiers import tls_group_name
from qureddy.core.quscore_factors import (
    ScoreCategory,
    ScoreFactor,
    eligible_tls13_suite,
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


def standalone_tls(row: Evidence) -> bool:
    """Keep the TLS assessment separate from SMTP delivery evidence."""
    return row.protocol == "tls" and row.email is None


def tls_observation(row: Evidence) -> bool:
    return standalone_tls(row) and attributable(row)


def _succeeded(row: Evidence) -> bool:
    """Require success at both process layers when exit codes were recorded."""
    return row.return_code in (None, 0) and (
        row.probe_result is None or row.probe_result.return_code == 0
    )


def confirmed_protocol_offer(row: Evidence) -> bool:
    """A completed protocol sweep must identify the asset and the probing runtime."""
    return (
        row.evidence_type == "tls.legacy.protocol"
        and row.observation_type is ObservationType.OFFERED
        and tls_observation(row)
        and _succeeded(row)
        and bool(row.asset_id.strip() and (row.runtime or "").strip())
    )


def complete_tls13(row: Evidence) -> bool:
    """Only a successful TLS handshake can demonstrate a second working path."""
    return (
        tls_observation(row)
        and row.evidence_type == "tls.negotiation"
        and row.observation_type is ObservationType.NEGOTIATED
        and row.protocol_version == "TLSv1.3"
        and eligible_tls13_suite(row.cipher_suite)
        and _succeeded(row)
    )


def classical_tls13(rows: Sequence[Evidence]) -> Evidence | None:
    """Prefer the dedicated control when several handshakes used classical groups."""
    return min(
        (
            row
            for row in rows
            if complete_tls13(row)
            and tls_group_name(row.negotiated_group or "")
            and path_protection(row) == "Classical"
        ),
        key=lambda row: (row.probe_role is not ProbeRole.CLASSICAL_CONTROL, row.id),
        default=None,
    )


def legacy_accepted(row: Evidence) -> bool:
    """One positive observation outweighs contradictory rejection records."""
    return row.protocol_version not in (None, "TLSv1.3") and row.observation_type in {
        ObservationType.OFFERED,
        ObservationType.NEGOTIATED,
        ObservationType.OBSERVED,
    }


def classical_legacy(row: Evidence) -> bool:
    """Only a measured group can identify the classical exchange."""
    return (
        legacy_accepted(row)
        and row.protocol_version in PROTOCOL_POINTS
        and path_protection(row) == "Classical"
    )


def offered_legacy_cipher(row: Evidence) -> bool:
    """An accepted suite can identify a fallback version even when the group is absent."""
    return (
        row.evidence_type == "tls.legacy.cipher" and bool(row.cipher_suite) and legacy_accepted(row)
    )


def rejected_control(row: Evidence) -> tuple[str, str] | None:
    """Cite the expected group of an explicitly rejected classical control."""
    if (
        row.probe_role is not ProbeRole.CLASSICAL_CONTROL
        or row.observation_type is not ObservationType.NOT_OFFERED
    ):
        return None
    group = tls_group_name(row.expected_group or "")
    return (group_name(group), row.id) if group else None


def exposure_candidate(row: Evidence) -> bool:
    """Only accepted protocol and suite observations support endpoint penalties."""
    return (
        tls_observation(row)
        and row.protocol_version in PROTOCOL_POINTS
        and legacy_accepted(row)
        and (row.evidence_type, row.observation_type)
        in {
            ("tls.legacy.protocol", ObservationType.OFFERED),
            ("tls.legacy.cipher", ObservationType.OFFERED),
            ("tls.negotiation", ObservationType.NEGOTIATED),
        }
    )


def fallback_factor(path: Evidence, rows: Sequence[Evidence]) -> ScoreFactor | None:
    """A classical session alone earns no second penalty for being classical."""
    if not complete_tls13(path) or path_protection(path) not in {"Hybrid", "Post-quantum"}:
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


def _scorable(row: Evidence, factors: tuple[ScoreFactor, ...]) -> bool:
    """A negotiated TLS 1.3 cipher alone cannot identify its key exchange."""
    roles = {f.category for f in factors}
    if ScoreCategory.CIPHER not in roles:
        return False
    if row.observation_type is ObservationType.NEGOTIATED and row.protocol_version == "TLSv1.3":
        return ScoreCategory.PQ_KEX in roles
    return True


def selected_path(rows: Sequence[Evidence]) -> tuple[Evidence, tuple[ScoreFactor, ...]] | None:
    """Prefer the primary negotiation. Rank whole alternatives without splicing probes."""
    candidates = []
    for row in rows:
        factors = _transport(row)
        if not _scorable(row, factors):
            continue
        negotiated = row.observation_type is ObservationType.NEGOTIATED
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
        and cert.signature_algorithm.strip().upper() not in {"", "UNKNOWN"}
        and (cert.chain is None or cert.chain.wire_index == 0)
    )


def _wire_certificate(row: Evidence) -> CertificateDetails | None:
    """Exclude offline inputs and failed signature observations from endpoint credit."""
    if not row.id or row.failure_category or row.evidence_type != "tls.cert.signature":
        return None
    if row.observation_type is not ObservationType.OBSERVED:
        return None
    cert = row.certificate
    return cert if cert and cert.input_kind is None else None


def endpoint_leaf(rows: Sequence[Evidence]) -> tuple[CertificateDetails, str, str] | None:
    """An independent fetch only supports credit for one unambiguous leaf."""
    certificates = [(cert, row.id) for row in rows if (cert := _wire_certificate(row))]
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
