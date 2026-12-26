# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Scan-level readiness + severity rollup — ONE source of truth (#248).

    Observations -> supported measurements -> optional endpoint grade

Folds a scanner's per-finding records into a single scan verdict. Both the TLS and
SSH scanners call these; previously SSH kept its own copy that omitted two readiness
tiers (QUANTUM_SAFE, NOT_APPLICABLE) so a future pure-PQ SSH KEX would silently roll
up to UNKNOWN, and used a bare ``max`` that raised on an empty finding set.
"""

from __future__ import annotations

from qureddy.core.asset_verdicts import AssetVerdict, ssh_host_key_verdict
from qureddy.core.email_scope import dkim_by_evidence, observed_arc
from qureddy.core.email_score import EmailScore, email_scores
from qureddy.core.models import (
    Evidence,
    Finding,
    ObservationType,
    Readiness,
    ScanResult,
    Severity,
)
from qureddy.core.nist_levels import KEX_EVIDENCE_TYPES
from qureddy.core.quscore import QuScoreResult, calculate_quscore
from qureddy.core.ssh_score import SSHScore, score_ssh_offers
from qureddy.core.vocabulary import WALLET_SIGNATURE_EVIDENCE

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

# Default readiness precedence, highest first. CLASSICALLY_WEAK stays above an offered-only
# PQ capability because broken classical crypto is exploitable today and SSH currently observes
# name-lists rather than a completed negotiation. A PQ finding backed by negotiated or observed
# evidence is handled first by ``scan_readiness`` so a working PQ path remains the PQ-readiness
# verdict while the independent hygiene axis carries present-day weakness.
READINESS_PRECEDENCE: tuple[Readiness, ...] = (
    Readiness.CLASSICALLY_WEAK,
    Readiness.TRANSITIONAL_HYBRID,
    Readiness.QUANTUM_SAFE,
    Readiness.QUANTUM_VULNERABLE,
    Readiness.UNKNOWN,
    Readiness.NOT_APPLICABLE,
)

_POSITIVE_READINESS: tuple[Readiness, ...] = (
    Readiness.TRANSITIONAL_HYBRID,
    Readiness.QUANTUM_SAFE,
)
_POSITIVE_OBSERVATIONS: frozenset[ObservationType] = frozenset(
    {ObservationType.NEGOTIATED, ObservationType.OBSERVED}
)
_NIST_EVIDENCE_TYPES: frozenset[str] = KEX_EVIDENCE_TYPES | frozenset(
    # A wallet account signs with secp256k1, so its signing algorithm carries a
    # NIST category the same way a host key or a certificate signature does.
    {"ssh.hostkey", "tls.cert.signature", "email.dkim.signature", WALLET_SIGNATURE_EVIDENCE}
)


def _observed_suite(item: Evidence) -> bool:
    """An offered or negotiated suite identifies measured protocol coverage."""
    return (
        item.failure_category is None
        and item.observation_type in {ObservationType.NEGOTIATED, ObservationType.OFFERED}
        and bool(item.protocol_version)
        and bool(item.cipher_suite)
    )


def _has_cert_signature(evidence: list[Evidence]) -> bool:
    """Certificate scans score signature algorithms without a protocol suite."""
    return any(
        item.evidence_type == "tls.cert.signature"
        and item.observation_type == ObservationType.OBSERVED
        and item.failure_category is None
        for item in evidence
    )


def scan_quscore(
    protocol: str, evidence: list[Evidence], findings: list[Finding]
) -> tuple[
    SSHScore | QuScoreResult | EmailScore | None,
    str | None,
    EmailScore | None,
    dict[str, EmailScore],
]:
    """Keep the summary grade and its scoped supporting assessments together."""
    protocol = protocol.casefold()
    if protocol == "email":
        mail, policy, deliveries = email_scores(
            evidence, dkim_by_evidence(findings, evidence), findings
        )
        return mail, mail.limitation_for(policy), policy, deliveries
    score, reason = _endpoint_grade(protocol, evidence, findings)
    return score, reason, None, {}


def _endpoint_grade(
    protocol: str, evidence: list[Evidence], findings: list[Finding]
) -> tuple[SSHScore | QuScoreResult | None, str | None]:
    """Keep offers, certificate signatures and negotiated sessions separate."""
    if protocol == "ssh":
        score = score_ssh_offers(evidence, findings)
        reason = "SSH needs classified exchange and host key offers from one server."
        return score, None if score else reason
    if protocol == "cert":
        if not _has_cert_signature(evidence):
            return None, "Certificate scan needs at least one parsed X.509 signature."
        score_cert = calculate_quscore([item.model_dump(mode="json") for item in evidence])
        return score_cert.model_copy(update={"scope": "certificate"}), None
    if protocol == "tls":
        return _tls_grade(evidence), None
    return None, None


def _tls_grade(evidence: list[Evidence]) -> QuScoreResult | None:
    """Require a measured suite before using the endpoint scorer."""
    rows = [item for item in evidence if item.protocol == "tls"]
    if not any(map(_observed_suite, rows)):
        return None
    return calculate_quscore([item.model_dump(mode="json") for item in rows])


def highest_severity(findings: list[Finding]) -> Severity | None:
    """Return the most-severe ``Severity`` across ``findings``, or None when empty."""
    if not findings:
        return None
    return max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER[s])


def ssh_asset_verdicts(result: ScanResult, evidence_type: str) -> dict[str, AssetVerdict]:
    """Prefer the highest-severity linked finding for each SSH algorithm.

    A weak KEX record describes the same algorithm as its ordinary offer. A
    host key may have an intrinsic rating without a finding. KEXINIT alone
    never establishes a negotiated session.
    """
    names = _ssh_asset_names(result, evidence_type)
    verdicts = _linked_verdicts(result.findings, names)
    if evidence_type == "ssh.hostkey":
        for name in names.values():
            if name not in verdicts and (intrinsic := ssh_host_key_verdict(name)) is not None:
                verdicts[name] = intrinsic
    return verdicts


def _ssh_asset_names(result: ScanResult, evidence_type: str) -> dict[str, str]:
    """Join per-algorithm weak observations to their ordinary inventory entries."""
    names: dict[str, str] = {}
    for item in result.evidence:
        if item.evidence_type.removesuffix(".weak") == evidence_type and item.algorithm:
            names[item.id] = item.algorithm
    return names


def _linked_verdicts(
    findings: tuple[Finding, ...], names: dict[str, str]
) -> dict[str, AssetVerdict]:
    """Resolve overlapping findings by severity for each named observation.

    Issue #1521: sort findings by severity descending to ensure deterministic
    verdict selection regardless of input order.
    """
    verdicts: dict[str, AssetVerdict] = {}
    # Sort by severity descending for deterministic first-match when equal
    sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity], reverse=True)
    for finding in sorted_findings:
        for evidence_id in finding.evidence_ids:
            if (name := names.get(evidence_id)) is None:
                continue
            current = verdicts.get(name)
            if current is None or SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[current[1]]:
                verdicts[name] = finding.readiness, finding.severity
    return verdicts


def cwe_severities(findings: tuple[Finding, ...]) -> tuple[tuple[str, Severity], ...]:
    """Rank each CWE once at the highest severity of its linked findings."""
    highest: dict[str, Severity] = {}
    for finding in findings:
        for cwe_id in finding.cwe_ids:
            current = highest.get(cwe_id)
            if current is None or SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[current]:
                highest[cwe_id] = finding.severity
    return tuple(sorted(highest.items(), key=lambda item: (-SEVERITY_ORDER[item[1]], item[0])))


def _conclusive_evidence_ids(evidence: list[Evidence] | None) -> frozenset[str]:
    """Return evidence identifiers that prove an observed protocol result."""
    if not evidence:
        return frozenset()
    return frozenset(
        item.id for item in evidence if item.observation_type in _POSITIVE_OBSERVATIONS
    )


def _first_matching_tier(
    readinesses: set[Readiness], precedence: tuple[Readiness, ...]
) -> Readiness | None:
    """Return the first readiness present in the ordered precedence tuple."""
    for tier in precedence:
        if tier in readinesses:
            return tier
    return None


def scan_readiness(findings: list[Finding], evidence: list[Evidence] | None = None) -> Readiness:
    """Roll up findings, preserving PQ support backed by conclusive evidence."""
    if not findings:
        return Readiness.UNKNOWN
    conclusive_evidence_ids = _conclusive_evidence_ids(evidence)
    conclusive_readinesses = {
        finding.readiness
        for finding in findings
        if conclusive_evidence_ids.intersection(finding.evidence_ids)
    }
    conclusive_readiness = _first_matching_tier(conclusive_readinesses, _POSITIVE_READINESS)
    if conclusive_readiness is not None:
        return conclusive_readiness
    readinesses = {f.readiness for f in findings}
    return _first_matching_tier(readinesses, READINESS_PRECEDENCE) or Readiness.UNKNOWN


def _inventory_level(record: Evidence) -> int | None:
    """A recorded version and cipher cannot stand in for a missing exchange group."""
    if record.failure_category is not None or record.evidence_type not in _NIST_EVIDENCE_TYPES:
        return None
    if record.email and record.evidence_type == "tls.negotiation" and not record.negotiated_group:
        return None
    return record.nist_quantum_security_level


def scan_nist_quantum_security_levels(evidence: list[Evidence]) -> tuple[int, ...] | None:
    """Return every observed NIST category for exchange and signature evidence.

    This is deliberately narrower than the readiness rollup: NIST/CycloneDX
    levels describe recognized algorithm observations, while readiness also
    incorporates failures, downgrade resistance, hygiene, and assurance. A
    classical CycloneDX level ``0`` remains distinct from ``None`` (unknown).
    Categories are deduplicated and sorted for deterministic output.
    """
    levels = {level for row in evidence if (level := _inventory_level(row)) is not None}
    # A delivery context can hold different ARC methods and an unrelated TLS group.
    for row in evidence:
        if arc := observed_arc(row):
            levels.update(
                profile.nist_quantum_security_level
                for sig in arc.signatures
                if (profile := sig.profile) and profile.nist_quantum_security_level is not None
            )
    return tuple(sorted(levels)) if levels else None
