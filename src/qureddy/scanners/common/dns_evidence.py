# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Normalized DNS records → public evidence and coverage for the caller's asset."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt, CoverageState
from qureddy.core.errors import TargetParseError
from qureddy.core.models import Evidence, ObservationType
from qureddy.scanners.common.dns_query import PINNED_SOURCE

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from qureddy.core.dns import DNSObservation, DNSRecord, DNSResponse
    from qureddy.core.models import Asset


_LOCAL_CHAIN = "Local chain validation"
_PINNED = "Pinned RRset signatures"


def _verdict_counts(records: Sequence[DNSObservation]) -> tuple[bool, str]:
    """Keep question counts separate from what the collector can attest to."""
    counts = Counter(record.dnssec for record in records)
    report = ", ".join(f"{n} {state}" for state, n in sorted(counts.items()))
    return counts.keys() == {"indeterminate"}, report


def dnssec_coverage_fact(
    records: Sequence[DNSObservation], coverage: Sequence[CoverageReceipt]
) -> str:
    """Summarize per-question source labels separately from local validation coverage."""
    inconclusive, report = _verdict_counts(records)
    checks = {item.scope: item.state for item in coverage if item.collector == "DNSSEC"}
    state = checks.get(_LOCAL_CHAIN)
    status = state.value.replace("_", " ") if state else "unreported"
    if _PINNED in checks:
        return f"DNSSEC · pinned signatures ({report}) · local chain {status}"
    if inconclusive:
        report = f"no conclusive source verdict ({report})"
    else:
        report = f"source reported {report}"
    return f"DNSSEC · {report} · local check {status}"


def dns_evidence(records: Sequence[DNSRecord], asset: Asset) -> Iterator[Evidence]:
    """Keep the original asset and stable question IDs while excluding raw record values."""
    for record in sorted(records, key=lambda row: (row.name, row.rrtype)):
        try:
            observation = record.observation()
        except ValueError:
            raise TargetParseError(f"invalid {record.rrtype} record in DNS snapshot") from None
        digest = observation.rrset_sha256
        yield Evidence(
            id=f"dns-{record.rrtype}-{record.name}",
            asset_id=asset.id,
            protocol="dns",
            evidence_type=f"dns.{record.rrtype.lower()}",
            observation_type=ObservationType.OBSERVED,
            source=record.source,
            dns=observation,
            notes=(f"RRset SHA-256 {digest}",) if digest else (),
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


def _pinned_coverage(records: Sequence[DNSResponse]) -> CoverageReceipt:
    """A bogus result is a completed signature check, not a successful validation."""
    counts = Counter(row.dnssec for row in records)
    checked = counts["secure"] + counts["bogus"]
    state = CoverageState.COMPLETE if checked == len(records) else CoverageState.PARTIAL
    if not checked:
        state = (
            CoverageState.FAILED
            if any(r.status == "answer" for r in records)
            else CoverageState.NOT_RUN
        )
    return CoverageReceipt(
        collector="DNSSEC",
        scope=_PINNED,
        state=state,
        reason=(
            f"{checked}/{len(records)} conclusive, {counts['bogus']} bogus. "
            "Only direct positive answers can be verified with the pinned zone key."
        ),
    )


def dns_collection_coverage(
    records: Sequence[DNSResponse], *, collector: str, scope: str
) -> Iterator[CoverageReceipt]:
    """Imports can copy any source label. Only a live run can attest to a local check."""
    if not records:
        return
    yield dns_coverage(records, collector=collector, scope=scope)
    reason = "No local validation was performed. Any supplied DNSSEC status is source-reported."
    if collector == "DNS":
        reason = "No trust anchor configured. Resolver flags alone cannot prove DNSSEC."
        pinned = [record for record in records if record.source == PINNED_SOURCE]
        if pinned:
            yield _pinned_coverage(pinned)
            reason = "Direct RRset checks do not validate delegations or authenticated denial."
    yield CoverageReceipt(
        collector="DNSSEC", scope=_LOCAL_CHAIN, state=CoverageState.NOT_RUN, reason=reason
    )
