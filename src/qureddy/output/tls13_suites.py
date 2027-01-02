# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared projection of canonical TLS 1.3 ciphersuite probe evidence."""

from __future__ import annotations

import operator
from typing import TYPE_CHECKING, Any

from qureddy.core.models import FailureCategory, ObservationType
from qureddy.core.policy import is_tls13_negotiation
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
_SUITE_STATES = {
    ObservationType.NEGOTIATED: "accepted",
    ObservationType.OBSERVED: "accepted",
    ObservationType.NOT_OFFERED: "declined",
    ObservationType.OFFERED: "offered",
}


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


def suite_attempt_view(evidence: Evidence) -> Evidence:
    """Correct a saved suite attribution for display while retaining its ID and raw probe."""
    if evidence.evidence_type != "tls.probe.not_offered" or not is_tls13_suite_probe(evidence):
        return evidence
    return evidence.model_copy(
        update={
            "evidence_type": "tls.probe.failure",
            "observation_type": ObservationType.NOT_TESTABLE,
            "failure_category": FailureCategory.TLS_HANDSHAKE_FAILED,
            "notes": (f"TLS 1.3 handshake failed with {evidence.cipher_suite}",),
        }
    )


def tls13_suite_state(evidence: Evidence) -> str:
    """Describe the explicit attempt, including saved OpenSSL handshake failures."""
    evidence = suite_attempt_view(evidence)
    if evidence.failure_category is FailureCategory.TLS_HANDSHAKE_FAILED:
        return "inconclusive"
    return _SUITE_STATES.get(evidence.observation_type, "not_tested")


def is_accepted_tls13_suite(evidence: Evidence) -> bool:
    """Return whether one suite observation can become a CBOM asset."""
    return is_tls13_suite_probe(evidence) and tls13_suite_state(evidence) == "accepted"


def _negotiated_suites(result: ScanResult) -> dict[tuple[str, str, str], str]:
    """Index the first successful handshake, including the primary group probes."""
    negotiated: dict[tuple[str, str, str], str] = {}
    for item in result.evidence:
        if is_tls13_negotiation(item) and item.runtime and item.cipher_suite:
            name, _ = cipher_suite_identity(item.cipher_suite)
            negotiated.setdefault((item.asset_id, item.runtime, name), item.id)
    return negotiated


def tls13_suite_rows(result: ScanResult) -> list[dict[str, Any]]:
    """Keep the attempt and link a successful handshake on the same asset and runtime."""
    negotiated = _negotiated_suites(result)
    rows = []
    for evidence in result.evidence:
        if not is_tls13_suite_probe(evidence):
            continue
        row = _suite_row(suite_attempt_view(evidence))
        if evidence.runtime and row["state"] != "accepted":
            key = (evidence.asset_id, evidence.runtime, row["name"])
            if key in negotiated:
                row["negotiated_evidence_id"] = negotiated[key]
        rows.append(row)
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
    "suite_attempt_view",
    "tls13_suite_rows",
    "tls13_suite_state",
]
