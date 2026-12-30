# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Normalized DNS records → public evidence and coverage for the caller's asset."""

from __future__ import annotations

from collections import Counter
from typing import TYPE_CHECKING

from qureddy.core.coverage import CoverageReceipt, CoverageState
from qureddy.core.dns import PINNED_SOURCE, VALIDATOR_SOURCE
from qureddy.core.dns_inventory import INVENTORY_QUESTIONS
from qureddy.core.errors import TargetParseError
from qureddy.core.models import Evidence, ObservationType
from qureddy.scanners.common.dns_publication import publication

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from qureddy.core.dns import DNSObservation, DNSRecord, DNSResponse
    from qureddy.core.models import Asset


_LOCAL_CHAIN = "Local chain validation"
_PINNED = "Pinned RRset signatures"
_VALIDATOR = "Validating resolver"


def _pinned_verdicts(records: Sequence[DNSResponse]) -> Counter[str]:
    """The configured resolver also returns errors and unauthenticated denials."""
    return Counter(
        row.dnssec for row in records if row.source == PINNED_SOURCE and row.status == "answer"
    )


def _counts(counts: Counter[str]) -> str:
    return ", ".join(f"{n} {state}" for state, n in sorted(counts.items()))


def _source_verdicts(records: Sequence[DNSObservation]) -> str:
    """A supplied label is distinct from an independent decision by this collector."""
    counts: Counter[str] = Counter(row.dnssec for row in records)
    if counts.keys() == {"indeterminate"}:
        return f"no conclusive source verdict ({_counts(counts)})"
    return f"source reported {_counts(counts)}"


def _pin_summary(records: Sequence[DNSObservation], state: CoverageState) -> str:
    """Summarize only answers eligible for direct verification."""
    report = _counts(_pinned_verdicts(records)) or "no positive answers"
    pinned = state.value.replace("_", " ")
    return f"pinned signatures {pinned} ({report})"


def dnssec_coverage_fact(
    records: Sequence[DNSObservation], coverage: Sequence[CoverageReceipt]
) -> str:
    """Summarize per-question source labels separately from local validation coverage."""
    checks = {item.scope: item.state for item in coverage if item.collector == "DNSSEC"}
    state = checks.get(_LOCAL_CHAIN)
    status = state.value.replace("_", " ") if state else "unreported"
    if _PINNED in checks and any(item.collector == "DNS" for item in coverage):
        return f"DNSSEC · {_pin_summary(records, checks[_PINNED])} · local chain {status}"
    if _VALIDATOR in checks:
        label = checks[_VALIDATOR].value
        return f"DNSSEC · validator {label} · {_source_verdicts(records)} · local chain {status}"
    return f"DNSSEC · {_source_verdicts(records)} · local check {status}"


def dns_evidence(records: Sequence[DNSRecord], asset: Asset) -> Iterator[Evidence]:
    """Keep the original asset and stable question IDs while excluding raw record values."""
    for record in sorted(records, key=lambda row: (row.name, row.rrtype)):
        try:
            decision = publication(asset.display_name, record) if asset.protocol == "dns" else None
            observation = record.observation(publication=decision)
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


def dns_attempts(records: Sequence[DNSResponse]) -> int:
    """Each primary lookup owns only the DS and DNSKEY questions it issued."""
    return sum(1 + record.denial_attempts for record in records)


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
    """Only positive answers can carry a directly checkable signature."""
    counts = _pinned_verdicts(records)
    positive = counts.total()
    checked = counts["secure"] + counts["bogus"]
    failed = sum(row.status == "error" for row in records)
    negative = len(records) - positive - failed
    state = CoverageState.COMPLETE if checked == positive else CoverageState.PARTIAL
    if not checked:
        state = CoverageState.FAILED if positive else CoverageState.NOT_RUN
    reason = "No positive answers to check."
    if positive:
        # A bogus result is a completed check, never a successful validation.
        reason = (
            f"Positive answers checked {checked}/{positive}. "
            f"{counts['secure']} verified, {counts['bogus']} bogus."
        )
    return CoverageReceipt(
        collector="DNSSEC",
        scope=_PINNED,
        state=state,
        reason=f"{reason} Excluded {negative} negative and {failed} failed lookups.",
    )


def _proof_queries(records: Sequence[DNSResponse]) -> str:
    """Count shared proof queries once, even if later answers reused the result."""
    ds = sum(len(row.ds_queries) for row in records)
    keys = sum(len(row.dnskey_queries) for row in records)
    counts = f"DS lookups: {ds}. DNSKEY lookups: {keys}."
    if any(row.rrtype in INVENTORY_QUESTIONS for row in records):
        return f"Additional delegation proof queries only. {counts}"
    return counts


def _validator_coverage(records: Sequence[DNSResponse]) -> CoverageReceipt:
    """Count the authenticated resolver's assertions separately from local validation."""
    failed = sum(row.status == "error" for row in records)
    secure = sum(row.dnssec == "secure" for row in records)
    insecure = sum(row.unsigned_delegation is not None for row in records)
    optout = sum(row.optout_span is not None for row in records)
    unresolved = len(records) - secure - insecure - optout - failed
    limit = " A missing AD flag alone leaves trust indeterminate." if unresolved else ""
    state = (
        CoverageState.COMPLETE
        if secure + insecure + optout == len(records)
        else CoverageState.PARTIAL
    )
    if failed == len(records):
        state = CoverageState.FAILED
    return CoverageReceipt(
        collector="DNSSEC",
        scope=_VALIDATOR,
        state=state,
        reason=(
            f"Resolver authenticated data for {secure}/{len(records)} questions. "
            f"{insecure} under proven unsigned delegations. "
            f"{optout} covered by verified NSEC3 Opt-Out. {failed} failed lookups. "
            f"Unresolved replies: {unresolved}. {_proof_queries(records)}{limit}"
        ),
    )


def _denial_limit(records: Sequence[DNSResponse]) -> str:
    """RFC 4035 §5.4 requires an authenticated proof in addition to a negative answer."""
    negative = sum(row.status in {"nodata", "nxdomain"} for row in records)
    if not negative:
        return ""
    suffix = "" if negative == 1 else "s"
    return f" No local proof of denial for {negative} negative response{suffix}."


def dns_collection_coverage(
    records: Sequence[DNSResponse], *, collector: str, scope: str
) -> Iterator[CoverageReceipt]:
    """Imports can copy any source label. Only a live run can attest to a local check."""
    if not records:
        return
    yield dns_coverage(records, collector=collector, scope=scope)
    reason = "No local validation was performed. Any supplied DNSSEC status is source-reported."
    if collector == "DNS":
        reason = (
            "No local validation without a trust anchor. Resolver flags alone cannot prove DNSSEC."
        )
        pinned = [record for record in records if record.source == PINNED_SOURCE]
        if pinned:
            yield _pinned_coverage(pinned)
            reason = "Direct RRset checks do not validate delegations."
        delegated = [record for record in records if record.source == VALIDATOR_SOURCE]
        if delegated:
            yield _validator_coverage(delegated)
            reason = "The validating resolver checks the DNSSEC chain on behalf of QuReddy."
    reason += _denial_limit(records)
    yield CoverageReceipt(
        collector="DNSSEC", scope=_LOCAL_CHAIN, state=CoverageState.NOT_RUN, reason=reason
    )
