# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Normalized DNS snapshots → public evidence and coverage for the caller's asset."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt, CoverageState
from qureddy.core.models import Evidence, ObservationType

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from qureddy.core.dns import DNSObservation, DNSRecord
    from qureddy.core.models import Asset


def dns_evidence(records: Sequence[DNSRecord], asset: Asset) -> Iterator[Evidence]:
    """Keep the original asset and stable question IDs while excluding raw record values."""
    for record in sorted(records, key=lambda row: (row.name, row.rrtype)):
        yield Evidence(
            id=f"dns-{record.rrtype}-{record.name}",
            asset_id=asset.id,
            protocol="dns",
            evidence_type=f"dns.{record.rrtype.lower()}",
            observation_type=ObservationType.OBSERVED,
            source=record.source,
            dns=record.observation(),
            notes=(f"RRset SHA-256 {record.digest}",),
        )


def dns_coverage(
    records: Sequence[DNSObservation], *, collector: str, scope: str
) -> CoverageReceipt:
    """Measure response availability. Each consumer decides which policies are assessable."""
    if not records:
        return CoverageReceipt(
            collector=collector,
            scope=scope,
            state=CoverageState.NOT_RUN,
            reason="No DNS observations",
        )
    count = len(records)
    incomplete = sum(not record.usable_response for record in records)
    state = CoverageState.PARTIAL if incomplete else CoverageState.COMPLETE
    if incomplete == count:
        state = CoverageState.FAILED
    return CoverageReceipt(
        collector=collector,
        scope=scope,
        state=state,
        reason=f"{count} questions, {incomplete} unusable",
    )
