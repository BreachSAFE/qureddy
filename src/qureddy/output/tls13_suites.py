# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Shared projection of canonical TLS 1.3 ciphersuite probe evidence."""

from __future__ import annotations

import operator
from typing import TYPE_CHECKING, Any

from qureddy.core.models import ObservationType
from qureddy.core.tls_cipher_suites import cipher_suite_identity

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, ScanResult


_TLS13_SUITE_EVIDENCE_TYPES = frozenset(
    {
        "tls.ciphersuite",
        "tls.ciphersuite_probe",
        "tls.negotiation.ciphersuite",
    }
)
_ACCEPTED_OBSERVATIONS = frozenset({ObservationType.NEGOTIATED, ObservationType.OBSERVED})


def is_tls13_suite_probe(evidence: Evidence) -> bool:
    """Return whether evidence belongs to an explicit TLS 1.3 suite sweep."""
    if (
        evidence.protocol != "tls"
        or evidence.protocol_version != "TLSv1.3"
        or not evidence.cipher_suite
    ):
        return False
    if evidence.evidence_type in _TLS13_SUITE_EVIDENCE_TYPES:
        return True
    probe = evidence.probe_result
    return probe is not None and "-ciphersuites" in probe.command.args


def tls13_suite_state(evidence: Evidence) -> str:
    """Map canonical observation state to the suite-sweep vocabulary."""
    if evidence.observation_type in _ACCEPTED_OBSERVATIONS:
        return "accepted"
    if evidence.observation_type is ObservationType.NOT_OFFERED:
        return "declined"
    if evidence.observation_type is ObservationType.OFFERED:
        return "offered"
    return "not_tested"


def is_accepted_tls13_suite(evidence: Evidence) -> bool:
    """Return whether one suite observation can become a CBOM asset."""
    return is_tls13_suite_probe(evidence) and evidence.observation_type in _ACCEPTED_OBSERVATIONS


def tls13_suite_rows(result: ScanResult) -> list[dict[str, Any]]:
    """Project explicit TLS 1.3 suite probes into one deterministic row shape."""
    rows = [_suite_row(evidence) for evidence in result.evidence if is_tls13_suite_probe(evidence)]
    return sorted(rows, key=operator.itemgetter("name", "evidence_id"))


def _suite_row(evidence: Evidence) -> dict[str, Any]:
    assert evidence.cipher_suite is not None  # noqa: S101 - guarded by caller
    name, identifiers = cipher_suite_identity(evidence.cipher_suite)
    probe = evidence.probe_result
    attempt_number = evidence.attempt_number
    if attempt_number is None and probe is not None:
        attempt_number = probe.attempt_number
    return {
        "evidence_id": evidence.id,
        "name": name,
        "observed_name": evidence.cipher_suite,
        "iana_identifiers": list(identifiers),
        "protocol_version": evidence.protocol_version,
        "negotiated_group": evidence.negotiated_group,
        "state": tls13_suite_state(evidence),
        "observation_type": evidence.observation_type.value,
        "runtime": evidence.runtime,
        "probe_role": evidence.probe_role.value if evidence.probe_role is not None else None,
        "probe_identity": evidence.probe_identity,
        "attempt_number": attempt_number,
    }


__all__ = [
    "is_accepted_tls13_suite",
    "is_tls13_suite_probe",
    "tls13_suite_rows",
    "tls13_suite_state",
]
