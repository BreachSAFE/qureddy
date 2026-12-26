# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Evidence/Finding builders for legacy_probe.py's protocol/cipher results.

Deliberately bypasses `core/policy.py`'s `classify_evidence` rule engine
rather than extending it: `RuleCondition` only supports equality
matching (`NEGOTIATED_GROUP`/`OBSERVATION_TYPE`/`FAILURE_CATEGORY`), and
"does this accepted-cipher list contain a weak marker" needs substring
matching the model doesn't support. Extending `RuleCondition` for one
new evidence shape is a bigger, riskier change than a small dedicated
builder — kept separate on purpose (issue #192).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.ciphers import cipher_primitive, weak_ciphers
from qureddy.core.ids import new_id
from qureddy.core.models import (
    Asset,
    Confidence,
    Evidence,
    Finding,
    ObservationType,
    Readiness,
    Severity,
)
from qureddy.scanners.common.finding_types import (
    FINDING_TYPE_CLASSICAL_PROTOCOL,
    FINDING_TYPE_LEGACY_PROTOCOL_NOT_OFFERED,
    FINDING_TYPE_LEGACY_PROTOCOL_OFFERED,
    FINDING_TYPE_WEAK_TRANSPORT,
)

if TYPE_CHECKING:
    from qureddy.core.coverage import CoverageReceipt
    from qureddy.scanners.tls.legacy_probe import LegacyProtocolResult


# Named once here (the module that owns this finding_type value) so
# Rich4's lookup imports it instead of re-typing the literal
# string in a second place — same pattern as _cert_findings.py's
# FINDING_TYPE_PQ_SIGNATURE/FINDING_TYPE_CLASSICAL_SIGNATURE.
def _legacy_protocol_notes(result: LegacyProtocolResult) -> tuple[str, ...]:
    """Notes for a completed legacy-protocol sweep (offered or not)."""
    notes: tuple[str, ...] = (
        (f"accepted ciphers: {', '.join(result.accepted_ciphers)}",)
        if result.accepted_ciphers
        else ("not offered",)
    )
    if result.probe_incomplete:
        notes = (*notes, "sweep incomplete — timed out before checking remaining candidates")
    return notes


def starttls_gap_evidence(asset: Asset, gap: CoverageReceipt) -> Evidence:
    """Expose the STARTTLS coverage gap to QuScore without inventing a protocol attempt."""
    return Evidence(
        id=new_id("ev"),
        asset_id=asset.id,
        evidence_type="tls.legacy.protocol",
        observation_type=ObservationType.NOT_TESTABLE,
        source=__name__,
        runtime=gap.runtime,
        notes=(f"{gap.scope} — {gap.reason}",),
    )


def evidence_from_legacy_result(
    asset: Asset, result: LegacyProtocolResult, *, runtime: str = "openssl"
) -> Evidence:
    """One Evidence record per legacy-protocol sweep, offered or not.

    Generated regardless of outcome (unlike the Finding below) so a
    scan's evidence list is a complete audit trail: "we checked TLS 1.0
    and confirmed it is not offered" is itself a real, positive signal,
    not noise to discard.

    Issue #246: that claim is only true when the sweep actually
    completed. `result.probe_incomplete` means a subprocess timeout cut
    it short with zero ciphers accepted — "not offered" would be a false
    negative in that case, not a real observation. Recorded as
    NOT_TESTABLE instead. A timeout *after* some ciphers were already
    accepted still reports OFFERED — those acceptances are real,
    positive observations regardless of whether the sweep finished.
    """
    if result.probe_incomplete and not result.accepted_ciphers:
        return Evidence(
            id=new_id("ev"),
            asset_id=asset.id,
            evidence_type="tls.legacy.protocol",
            observation_type=ObservationType.NOT_TESTABLE,
            source="qureddy.scanners.tls.legacy_probe",
            runtime=runtime,
            protocol_version=result.protocol_version,
            duration_ms=result.duration_ms,
            notes=("probe did not complete (timeout) — protocol support undetermined",),
        )
    notes = (*_legacy_protocol_notes(result), f"runtime={runtime}")
    # A completed sweep with zero accepted ciphers is a confirmed "not offered", not an
    # OFFERED observation; tagging it OFFERED made the CBOM's positive-observation filter
    # claim the endpoint *provides* TLS 1.0/1.1 for essentially every modern target (#137).
    observation_type = ObservationType.OFFERED if result.offered else ObservationType.NOT_OFFERED
    return Evidence(
        id=new_id("ev"),
        asset_id=asset.id,
        evidence_type="tls.legacy.protocol",
        observation_type=observation_type,
        source="qureddy.scanners.tls.legacy_probe",
        runtime=runtime,
        protocol_version=result.protocol_version,
        duration_ms=result.duration_ms,
        notes=notes,
    )


def cipher_evidence_from_legacy_result(
    asset: Asset, result: LegacyProtocolResult, *, runtime: str = "openssl"
) -> list[Evidence]:
    """One Evidence per accepted legacy cipher (#303).

    Lets the CBOM inventory the weak/legacy cipher surface as first-class components rather
    than free text in a notes blob.
    Only emitted for an offered protocol with accepted ciphers. Each carries the cipher name
    in ``negotiated_group`` (the field the shared crypto-asset emitter reads) under a distinct
    ``tls.legacy.cipher`` evidence type, so the legacy-cipher emitter classifies it (primitive,
    strength, weak marker) rather than the generic algorithm emitter.
    """
    if not result.offered:
        return []
    accepted = result.accepted_cipher_bits or tuple(
        (cipher, None) for cipher in result.accepted_ciphers
    )
    return [
        Evidence(
            id=new_id("ev"),
            asset_id=asset.id,
            evidence_type="tls.legacy.cipher",
            observation_type=ObservationType.OFFERED,
            source="qureddy.scanners.tls.legacy_probe",
            protocol="tls",
            runtime=runtime,
            protocol_version=result.protocol_version,
            cipher_suite=cipher,
            algorithm=cipher,
            primitive=cipher_primitive(cipher),
            negotiated_group=cipher,
            key_bits=key_bits,
            notes=(f"accepted on {result.protocol_version}", f"runtime={runtime}"),
        )
        for cipher, key_bits in accepted
    ]


_DEPRECATED_PROTOCOLS = frozenset({"TLSv1", "TLSv1.1"})


def _not_offered_finding(
    asset: Asset,
    evidence: Evidence,
    result: LegacyProtocolResult,
    runtime: str,
) -> Finding:
    """Finding for a deprecated protocol confirmed not offered (hardening observation)."""
    return Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id=FINDING_TYPE_LEGACY_PROTOCOL_NOT_OFFERED,
        finding_type=FINDING_TYPE_LEGACY_PROTOCOL_NOT_OFFERED,
        title=f"{result.protocol_version} not offered",
        description=(
            f"{result.protocol_version} is deprecated per PCI-DSS/NIST SP 800-52 "
            f"and was confirmed not offered by this endpoint."
        ),
        severity=Severity.INFO,
        readiness=Readiness.NOT_APPLICABLE,
        confidence=Confidence.HIGH,
        runtime=runtime,
        protocol_version=result.protocol_version,
    )


def finding_from_legacy_result(
    asset: Asset,
    evidence: Evidence,
    result: LegacyProtocolResult,
    *,
    runtime: str = "openssl",
) -> tuple[Finding, ...]:
    """Build findings for legacy protocol observations.

    For NOT_OFFERED deprecated protocols (TLS 1.0/1.1), emits a hardening
    observation confirming the deprecated protocol is disabled (#642).

    For OFFERED protocols:

    TLS 1.0/1.1 are themselves deprecated (PCI-DSS/NIST SP 800-52) —
    always a finding when offered, regardless of cipher.

    TLS 1.2 is *not* deprecated (NIST SP 800-52 Rev. 2 still allows it
    as the floor) and coexists with TLS 1.3 on most real servers by
    design (confirmed live: breachsafe.io, this project's own target,
    offers TLS 1.2 alongside a clean PQC-hybrid TLS 1.3 config) — a
    naive "any legacy protocol = classically_weak" rule made that
    ordinary, common case look identical to a genuinely deprecated
    TLS 1.0 server, both in severity and in readiness rollup.

    Issue #240: a TLS-1.2-only server with no deprecated protocol and no
    weak cipher is not "classically broken" (correct for a generic
    vulnerability scanner) but IS quantum_vulnerable for a PQ-readiness
    scanner: ECDHE/RSA key establishment provides no PQ confidentiality
    regardless of whether it's broken by today's classical attacks.
    `_summary.py`'s readiness precedence already ranks TRANSITIONAL_HYBRID
    above QUANTUM_VULNERABLE, so this finding is correctly superseded
    when a hybrid TLS 1.3 finding is also present — it only becomes the
    scan's verdict when TLS 1.2 is the only protocol actually offered.

    A deprecated protocol and a weak accepted cipher are separate facts, so
    both findings are retained when they overlap. A weak cipher is CRITICAL
    in that compound case and HIGH otherwise. The classical-protocol-only
    case is LOW: it is expected, common behavior, not a defect being flagged.
    """
    # Issue #642: emit hardening findings for deprecated protocols confirmed not offered.
    # Issue #1464: only emit "not offered" when the sweep actually completed. A timed-out
    # sweep with no accepted ciphers is NOT_TESTABLE, not a confirmed negative.
    if not result.offered:
        if result.probe_incomplete:
            # Sweep didn't complete — cannot confirm "not offered", skip finding.
            return ()
        if result.protocol_version in _DEPRECATED_PROTOCOLS:
            return (_not_offered_finding(asset, evidence, result, runtime),)
        return ()
    matched = weak_ciphers(result.accepted_ciphers)
    deprecated_protocol = result.protocol_version in _DEPRECATED_PROTOCOLS
    cipher_list = ", ".join(result.accepted_ciphers)
    findings: list[Finding] = []
    if deprecated_protocol:
        findings.append(_legacy_protocol_finding(asset, evidence, result, cipher_list, runtime))
    if matched:
        findings.extend(
            _weak_cipher_findings(
                asset,
                evidence,
                result,
                cipher_list,
                matched,
                runtime,
                deprecated_protocol=deprecated_protocol,
            )
        )
    if not findings:
        findings.append(_classical_protocol_finding(asset, evidence, result, cipher_list, runtime))
    return tuple(findings)


def _classical_protocol_finding(
    asset: Asset,
    evidence: Evidence,
    result: LegacyProtocolResult,
    cipher_list: str,
    runtime: str,
) -> Finding:
    """Finding for a non-deprecated, non-weak but purely classical protocol."""
    return Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id="tls.classical.protocol_offered",
        finding_type=FINDING_TYPE_CLASSICAL_PROTOCOL,
        title=f"{result.protocol_version} offers classical key establishment",
        description=(
            f"{result.protocol_version} negotiated classical cipher suites "
            f"({cipher_list}); this provides no post-quantum confidentiality."
        ),
        severity=Severity.LOW,
        readiness=Readiness.QUANTUM_VULNERABLE,
        confidence=Confidence.HIGH,
        runtime=runtime,
        protocol_version=result.protocol_version,
        algorithm=result.accepted_ciphers[0] if result.accepted_ciphers else None,
    )


def _legacy_protocol_finding(
    asset: Asset,
    evidence: Evidence,
    result: LegacyProtocolResult,
    cipher_list: str,
    runtime: str,
) -> Finding:
    """Build the single-fact finding for an offered deprecated protocol."""
    return Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id=FINDING_TYPE_LEGACY_PROTOCOL_OFFERED,
        finding_type=FINDING_TYPE_LEGACY_PROTOCOL_OFFERED,
        title=f"{result.protocol_version} offered",
        description=(
            f"{result.protocol_version} is deprecated per PCI-DSS/NIST SP 800-52. "
            f"Accepted ciphers: {cipher_list}."
        ),
        severity=Severity.MEDIUM,
        readiness=Readiness.CLASSICALLY_WEAK,
        confidence=Confidence.HIGH,
        runtime=runtime,
        protocol_version=result.protocol_version,
        algorithm=result.accepted_ciphers[0] if result.accepted_ciphers else None,
        references=(
            "https://csrc.nist.gov/pubs/sp/800/52/r2/final",
            "https://www.pcisecuritystandards.org/document_library/",
        ),
        remediation=(
            f"Disable {result.protocol_version}. Configure minimum protocol version to TLS 1.2 or TLS 1.3."
        ),
    )


def _weak_cipher_findings(
    asset: Asset,
    evidence: Evidence,
    result: LegacyProtocolResult,
    cipher_list: str,
    matched: tuple[str, ...],
    runtime: str,
    *,
    deprecated_protocol: bool,
) -> tuple[Finding, ...]:
    """Build one structured finding for each accepted weak cipher.

    ``Finding.algorithm`` is singular, so retaining only ``matched[0]`` would
    make every additional weak suite disappear from machine-readable output.
    The shared evidence record still anchors each finding to the one observed
    protocol sweep and the full accepted list remains available in each
    description for human context.
    """
    return tuple(
        Finding(
            id=new_id("finding"),
            asset_id=asset.id,
            evidence_ids=(evidence.id,),
            rule_id=FINDING_TYPE_WEAK_TRANSPORT,
            finding_type=FINDING_TYPE_WEAK_TRANSPORT,
            title=f"{result.protocol_version} accepts known-weak cipher {cipher}",
            description=(f"Accepted weak cipher: {cipher}. All accepted ciphers: {cipher_list}."),
            severity=Severity.CRITICAL if deprecated_protocol else Severity.HIGH,
            readiness=Readiness.CLASSICALLY_WEAK,
            confidence=Confidence.HIGH,
            algorithm=cipher,
            runtime=runtime,
            protocol_version=result.protocol_version,
            references=(
                "https://sweet32.info/",
                "https://csrc.nist.gov/pubs/sp/800/131/a/r2/final",
            ),
            remediation=(
                f"Remove weak cipher suite {cipher}. Use only AES-GCM or ChaCha20-Poly1305."
            ),
        )
        for cipher in matched
    )
