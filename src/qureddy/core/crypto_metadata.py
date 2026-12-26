# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical crypto metadata resolution for every output projection.

    Evidence / Finding fields
              │
              ▼
    shared OID + algorithm profile + cipher strength registries
              │
              ▼
    OID · NIST category · classical bits · classification status

This module classifies facts only. It never assigns a whole-suite OID to a
composite construction and never turns an unknown value into a guessed rating.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, NamedTuple

from qureddy.core.algorithm_profile import classify_key_exchange, classify_signature_algorithm
from qureddy.core.ciphers import cipher_classical_bits
from qureddy.core.crypto_oids import algorithm_oid
from qureddy.core.crypto_strength import classical_security_level_for_family
from qureddy.core.models import CryptoClassificationStatus, ObservationType
from qureddy.core.pqc import is_pq_kem

if TYPE_CHECKING:
    from qureddy.core.algorithm_profile import AlgorithmProfile
    from qureddy.core.models import Evidence, Finding


class CryptoMetadata(NamedTuple):
    """Resolved metadata copied into the canonical domain record."""

    oid: str | None
    nist_quantum_security_level: int | None
    classical_security_level: int | None
    classification_status: CryptoClassificationStatus


_NOT_OBSERVED = frozenset(
    {ObservationType.NOT_OFFERED, ObservationType.NOT_TESTABLE, ObservationType.NO_RESPONSE}
)


def finding_observation_type(finding: Finding, evidence: dict[str, Evidence]) -> ObservationType:
    """Allow classification only when the finding has support on its own asset."""
    state = ObservationType.NOT_TESTABLE
    for ref in finding.evidence_ids:
        row = evidence[ref]
        if row.asset_id != finding.asset_id:
            continue
        state = row.observation_type
        # A failed probe cannot erase a positive observation elsewhere in the same finding.
        if state not in _NOT_OBSERVED:
            break
    return state


def resolve_crypto_metadata(
    *,
    observation_type: ObservationType,
    algorithm: str | None,
    negotiated_group: str | None,
    cipher_suite: str | None,
    oid: str | None,
    nist_quantum_security_level: int | None,
    classical_security_level: int | None,
    key_bits: int | None = None,
) -> CryptoMetadata:
    """Resolve one record without inventing metadata for absent observations."""
    if observation_type in _NOT_OBSERVED:
        return CryptoMetadata(None, None, None, CryptoClassificationStatus.NOT_OBSERVED)
    candidate = algorithm or negotiated_group
    if candidate is None:
        return _unidentified_metadata(cipher_suite)
    if cipher_suite and candidate.casefold() == cipher_suite.casefold():
        return CryptoMetadata(None, None, None, CryptoClassificationStatus.NOT_APPLICABLE_COMPOSITE)
    profile = classify_key_exchange(candidate) or classify_signature_algorithm(candidate)
    nist_level, classical_level = _security_levels(
        candidate,
        profile,
        nist_quantum_security_level,
        classical_security_level,
        key_bits,
    )
    if is_pq_kem(candidate) and classical_level is not None:
        return CryptoMetadata(
            None, nist_level, classical_level, CryptoClassificationStatus.NOT_APPLICABLE_COMPOSITE
        )
    resolved_oid = oid or algorithm_oid(candidate)
    status = _classification_status(resolved_oid, nist_level, classical_level)
    return CryptoMetadata(resolved_oid, nist_level, classical_level, status)


def _unidentified_metadata(cipher_suite: str | None) -> CryptoMetadata:
    """Classify a record that has no standalone algorithm candidate."""
    status = (
        CryptoClassificationStatus.NOT_APPLICABLE_COMPOSITE
        if cipher_suite
        else CryptoClassificationStatus.UNCLASSIFIED
    )
    return CryptoMetadata(None, None, None, status)


def _security_levels(
    candidate: str,
    profile: AlgorithmProfile | None,
    nist_level: int | None,
    classical_level: int | None,
    key_bits: int | None,
) -> tuple[int | None, int | None]:
    """Fill reviewed NIST and classical levels from the shared registries."""
    profile_nist = profile.nist_quantum_security_level if profile is not None else None
    profile_classical = profile.classical_security_level if profile is not None else None
    nist_level = nist_level if nist_level is not None else profile_nist
    classical_level = classical_level if classical_level is not None else profile_classical
    if classical_level is None and candidate.casefold() not in {"none", "hmac-none"}:
        classical_level = cipher_classical_bits(candidate)
    if classical_level is None and key_bits is not None:
        classical_level = _key_size_strength(profile, key_bits)
    return nist_level, classical_level


def _key_size_strength(profile: AlgorithmProfile | None, key_bits: int) -> int | None:
    """Map a classified RSA, finite-field, or elliptic-curve key size to strength."""
    if profile is None:
        return None
    if profile.family in {"RSA", "FFDH"}:
        return classical_security_level_for_family(profile.family, key_bits)
    if profile.family in {"EC", "ECDSA"}:
        return classical_security_level_for_family("EC", key_bits)
    return None


def _classification_status(
    oid: str | None, nist_level: int | None, classical_level: int | None
) -> CryptoClassificationStatus:
    """Return classified only when a reviewed metadata value was resolved."""
    if oid is not None or nist_level is not None or classical_level is not None:
        return CryptoClassificationStatus.CLASSIFIED
    return CryptoClassificationStatus.UNCLASSIFIED
