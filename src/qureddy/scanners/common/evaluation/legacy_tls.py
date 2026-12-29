# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Offered TLS protocols + linked findings → ordered version labels → registry guidance."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.rules import protocol_guidance
from qureddy.core.vocabulary import ObservationType
from qureddy.scanners.common.finding_types import FINDING_TYPE_LEGACY_PROTOCOL_OFFERED

if TYPE_CHECKING:
    from qureddy.core.models import Evidence, Finding

_VERSIONS = (("TLSv1", "TLS 1.0"), ("TLSv1.1", "TLS 1.1"))
_HIGHER_PRIORITY = frozenset(
    {"tls_name_mismatch", "tls_chain_verification_failed", "weak_classical_algorithm_observed"}
)


def legacy_tls_guidance(
    findings: list[Finding], evidence: list[Evidence], codes: tuple[str, ...]
) -> tuple[str, str] | None:
    """Name only versions confirmed by the finding's own probe and runtime.

    Multiple runtimes can observe the same version. Collapse labels here while
    preserving every finding, evidence reference and exporter identity.
    """
    if "deprecated_protocol_observed" not in codes or not _HIGHER_PRIORITY.isdisjoint(codes):
        return None
    offers = {
        (row.id, row.asset_id, row.runtime, row.protocol_version)
        for row in evidence
        if row.protocol == "tls"
        and row.email is None
        and row.evidence_type == "tls.legacy.protocol"
        and row.observation_type is ObservationType.OFFERED
        and row.id.strip()
        and row.asset_id.strip()
        and row.runtime
        and row.failure_category is None
        and row.return_code in (None, 0)
        and (
            row.probe_result is None
            or (row.probe_result.failure_category is None and row.probe_result.return_code == 0)
        )
    }
    versions = {
        finding.protocol_version
        for finding in findings
        if finding.rule_id == FINDING_TYPE_LEGACY_PROTOCOL_OFFERED and finding.protocol == "tls"
        for ref in finding.evidence_ids
        if (ref, finding.asset_id, finding.runtime, finding.protocol_version) in offers
    }
    labels = [label for version, label in _VERSIONS if version in versions]
    if not labels:
        return None
    return protocol_guidance(FINDING_TYPE_LEGACY_PROTOCOL_OFFERED, " and ".join(labels))
