# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Normalized DNS snapshots → public evidence and coverage for the caller's asset."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt, CoverageState
from qureddy.core.errors import TargetParseError
from qureddy.core.models import Evidence, ObservationType

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from qureddy.core.dns import DNSObservation, DNSRecord, DNSResponse
    from qureddy.core.models import Asset


_LOCAL_CHAIN = "Local chain validation"


def dnssec_coverage_fact(
    records: Sequence[DNSObservation], coverage: Sequence[CoverageReceipt]
) -> str:
    """Summarize per-question source labels separately from local validation coverage."""
    counts = Counter(record.dnssec for record in records)
    report = ", ".join(f"{n} {state}" for state, n in sorted(counts.items()))
    if counts.keys() == {"indeterminate"}:
        report = f"no conclusive source verdict ({report})"
    else:
        report = f"source reported {report}"
    local = next(
        (item for item in coverage if item.collector == "DNSSEC" and item.scope == _LOCAL_CHAIN),
        None,
    )
    status = local.state.value.replace("_", " ") if local else "unreported"
    return f"DNSSEC · {report} · local check {status}"


def dns_evidence(records: Sequence[DNSRecord], asset: Asset) -> Iterator[Evidence]:
    """Keep the original asset and stable question IDs while excluding raw record values."""
    for record in sorted(records, key=lambda row: (row.name, row.rrtype)):
        try:
            observation = record.observation()
        except ValueError:
            raise TargetParseError(f"invalid {record.rrtype} record in DNS snapshot") from None
        yield Evidence(
            id=f"dns-{record.rrtype}-{record.name}",
            asset_id=asset.id,
            protocol="dns",
            evidence_type=f"dns.{record.rrtype.lower()}",
            observation_type=ObservationType.OBSERVED,
            source=record.source,
            dns=observation,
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
        scope=_LOCAL_CHAIN,
        state=CoverageState.NOT_RUN,
        reason=(
            "No local validation was performed. Any supplied DNSSEC status is source-reported."
        ),
    )
