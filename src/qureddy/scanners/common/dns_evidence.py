# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Normalized DNS snapshots → public evidence and coverage for the caller's asset."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt, CoverageState
from qureddy.core.dns_policy import policy_metadata
from qureddy.core.dnssec import dnssec_metadata
from qureddy.core.errors import TargetParseError
from qureddy.core.models import Evidence, ObservationType

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from qureddy.core.dns import DNSObservation, DNSRecord, DNSResponse
    from qureddy.core.models import Asset


def _observation(record: DNSRecord, *, include_details: bool) -> DNSObservation:
    """Mail interprets its own TLSA policy. Inventory consumers request typed RDATA."""
    if not include_details:
        return record.observation()
    try:
        details = dnssec_metadata(record) or policy_metadata(record)
        return record.observation(details=details)
    except ValueError:
        raise TargetParseError(f"invalid {record.rrtype} record in DNS snapshot") from None


def dns_evidence(
    records: Sequence[DNSRecord], asset: Asset, *, include_details: bool = False
) -> Iterator[Evidence]:
    """Keep the original asset and stable question IDs while excluding raw record values."""
    for record in sorted(records, key=lambda row: (row.name, row.rrtype)):
        yield Evidence(
            id=f"dns-{record.rrtype}-{record.name}",
            asset_id=asset.id,
            protocol="dns",
            evidence_type=f"dns.{record.rrtype.lower()}",
            observation_type=ObservationType.OBSERVED,
            source=record.source,
            dns=_observation(record, include_details=include_details),
            notes=(f"RRset SHA-256 {record.digest}",),
        )


def dns_coverage(records: Sequence[DNSResponse], *, collector: str, scope: str) -> CoverageReceipt:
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


def dns_snapshot_coverage(
    records: Sequence[DNSResponse], *, collector: str, scope: str
) -> Iterator[CoverageReceipt]:
    """Keep source-reported DNSSEC states distinct from local chain validation.

    Neither an imported label nor a resolver response proves that QuReddy performed
    validation (RFC 4035 §4.9.3). Only a future local validator can attest to that.
    """
    if not records:
        return
    yield dns_coverage(records, collector=collector, scope=scope)
    yield CoverageReceipt(
        collector="DNSSEC",
        scope="Local chain validation",
        state=CoverageState.NOT_RUN,
        reason=(
            "No local validation was performed. Any supplied DNSSEC status is source-reported."
        ),
    )
