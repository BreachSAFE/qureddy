# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Regression tests for structured posture interpretation.

    evidence/finding inputs
           ├─ observed peer facts → posture verdict
           └─ target failure → NOT_TESTABLE, no peer-behaviour claim
                └─ machine fields and human-readable display

The failure branch is pinned separately because a plausible-looking headline
can otherwise hide an invalid evidence state.
"""

from __future__ import annotations

import pytest

from qureddy.core.models import (
    AxisStatus,
    Confidence,
    Evidence,
    FailureCategory,
    Finding,
    HndlExposure,
    HygieneStatus,
    ObservationType,
    PqcSupport,
    Readiness,
    ScanTarget,
    Severity,
)
from qureddy.scanners.common.evaluation.facts import normalize_facts
from qureddy.scanners.common.posture import build_interpretation, build_scan_summary


def _finding(
    rule_id: str,
    finding_type: str,
    readiness: Readiness,
    *,
    protocol: str = "tls",
) -> Finding:
    return Finding(
        id=rule_id,
        asset_id="asset-1",
        evidence_ids=("ev-1",),
        rule_id=rule_id,
        finding_type=finding_type,
        title=rule_id,
        description=rule_id,
        severity=Severity.INFO,
        readiness=readiness,
        confidence=Confidence.HIGH,
        protocol=protocol,
    )


def _ssh_evidence(evidence_type: str = "ssh.hostkey") -> Evidence:
    return Evidence(
        id="ev-ssh-1",
        asset_id="asset-1",
        evidence_type=evidence_type,
        observation_type=ObservationType.OFFERED,
        source="test",
        protocol="ssh",
    )


@pytest.mark.parametrize("protocol", ["btc", "eth"])
def test_wallet_information_does_not_override_a_classical_signature(protocol: str) -> None:
    signature = Evidence(
        id="ev-1",
        asset_id="asset-1",
        evidence_type="wallet.signature",
        observation_type=ObservationType.OBSERVED,
        source="test",
        protocol=protocol,
        algorithm="ECDSA-secp256k1",
        nist_quantum_security_level=0,
    )
    findings = [
        _finding("algorithm", "algorithm", Readiness.QUANTUM_VULNERABLE, protocol=protocol),
        _finding(
            "address.encoding", "address.encoding", Readiness.NOT_APPLICABLE, protocol=protocol
        ),
    ]
    result = build_interpretation(findings, [signature], None, protocol=protocol)
    assert result.reason_codes == ("classical_wallet_signature_observed",)
    assert result.effective is Readiness.QUANTUM_VULNERABLE
    assert result.display.quantum_protection == result.display.evaluation.protection
    assert "key exchange" not in result.display.quantum_protection
    assert "protocol" not in result.display.current_hygiene.casefold()


def test_informational_reason_is_a_fallback_only() -> None:
    info = _finding("info", "info", Readiness.NOT_APPLICABLE)
    assert build_interpretation([info], [], None).reason_codes == ("not_applicable_observation",)
    failed = build_interpretation([info], [], FailureCategory.TARGET_CONNECT_FAILED)
    assert failed.reason_codes == ("target_connect_failed",)


def test_failed_hybrid_probe_does_not_claim_classical_only() -> None:
    interpretation = build_interpretation(
        [
            _finding("tls.hybrid.probe_failed", "tls.kex.hybrid_probe", Readiness.UNKNOWN),
            _finding(
                "tls.classical.negotiated_x25519",
                "tls.kex.classical",
                Readiness.QUANTUM_VULNERABLE,
            ),
        ],
        [],
        None,
    )

    assert interpretation.effective is Readiness.QUANTUM_VULNERABLE
    assert interpretation.axes.pqc_support is PqcSupport.UNKNOWN
    assert interpretation.axes.key_exchange.value == "unknown"
    assert "hybrid_probe_failed" in interpretation.reason_codes


def test_certificate_signature_never_becomes_negotiated_algorithm() -> None:
    finding = Finding(
        id="finding-cert",
        asset_id="asset-1",
        evidence_ids=("ev-cert",),
        rule_id="tls.cert.weak_signature_algorithm",
        finding_type="tls.cert.classical_signature",
        title="Weak certificate signature",
        description="certificate signature",
        severity=Severity.MEDIUM,
        readiness=Readiness.CLASSICALLY_WEAK,
        confidence=Confidence.HIGH,
        algorithm="sha256WithRSAEncryption",
    )
    evidence = Evidence(
        id="ev-cert",
        asset_id="asset-1",
        evidence_type="tls.cert.signature",
        observation_type=ObservationType.OBSERVED,
        source="certificate",
        algorithm="sha256WithRSAEncryption",
    )

    facts = normalize_facts(
        [finding],
        [evidence],
        protocol="tls",
        support=PqcSupport.UNKNOWN,
        hndl_exposure=HndlExposure.UNKNOWN,
        hygiene_status=HygieneStatus.UNKNOWN,
    )

    assert facts.negotiated_algorithm is None
    assert facts.certificate_chain_signature == "sha256WithRSAEncryption"


def test_rejected_classical_control_does_not_claim_classical_negotiated() -> None:
    interpretation = build_interpretation(
        [
            _finding(
                "tls.hybrid.negotiated_pq",
                "tls.kex.hybrid",
                Readiness.TRANSITIONAL_HYBRID,
            ),
            _finding(
                "tls.classical.control_rejected",
                "tls.kex.classical_control_rejected",
                Readiness.NOT_APPLICABLE,
            ),
        ],
        [],
        None,
    )

    assert interpretation.axes.pqc_support is PqcSupport.HYBRID_OBSERVED
    assert interpretation.axes.key_exchange is AxisStatus.HYBRID
    assert "classical_kex_negotiated" not in interpretation.reason_codes


def test_failed_target_is_not_testable_even_with_partial_findings() -> None:
    interpretation = build_interpretation(
        [
            _finding(
                "tls.classical.negotiated_x25519", "tls.kex.classical", Readiness.QUANTUM_VULNERABLE
            )
        ],
        [],
        FailureCategory.TARGET_CONNECT_FAILED,
    )

    assert interpretation.axes.pqc_support is PqcSupport.NOT_TESTABLE
    assert interpretation.axes.key_exchange.value == "not_testable"
    assert interpretation.axes.authentication.value == "not_testable"


def test_transport_failed_pq_probe_cannot_roll_up_as_quantum_vulnerable() -> None:
    evidence = [
        Evidence(
            id="ev-1",
            asset_id="asset-1",
            evidence_type="tls.probe.failure",
            observation_type=ObservationType.NOT_TESTABLE,
            source="openssl",
            protocol="tls",
            failure_category=FailureCategory.MIDDLEBOX_OR_MTU_FAILURE,
        ),
        Evidence(
            id="ev-classical",
            asset_id="asset-1",
            evidence_type="tls.negotiation",
            observation_type=ObservationType.NEGOTIATED,
            source="openssl",
            protocol="tls",
            negotiated_group="X25519",
            nist_quantum_security_level=0,
        ),
    ]
    findings = [
        _finding("tls.hybrid.probe_failed", "tls.kex.probe_failed", Readiness.UNKNOWN),
        Finding(
            id="finding-classical",
            asset_id="asset-1",
            evidence_ids=("ev-classical",),
            rule_id="tls.classical.negotiated_x25519",
            finding_type="tls.kex.classical",
            title="classical",
            description="classical",
            severity=Severity.LOW,
            readiness=Readiness.QUANTUM_VULNERABLE,
            confidence=Confidence.HIGH,
            protocol="tls",
        ),
    ]

    summary = build_scan_summary(
        ScanTarget(
            original_input="example.com",
            host="example.com",
            port=443,
            sni="example.com",
            locator="tls://example.com:443",
        ),
        findings,
        evidence,
        FailureCategory.MIDDLEBOX_OR_MTU_FAILURE,
        protocol="tls",
    )

    assert summary.readiness is Readiness.UNKNOWN
    assert summary.interpretation.hndl_exposure is HndlExposure.UNKNOWN
    assert summary.nist_quantum_security_level_max is None


def test_failed_target_does_not_claim_classical_key_exchange_observed() -> None:
    """Do not turn a failed connection into peer-behaviour evidence (#896)."""
    interpretation = build_interpretation(
        [
            _finding("tls.hybrid.probe_failed", "tls.kex.hybrid_probe", Readiness.UNKNOWN),
            _finding(
                "tls.classical.negotiated_x25519",
                "tls.kex.classical",
                Readiness.QUANTUM_VULNERABLE,
            ),
        ],
        [],
        FailureCategory.TARGET_CONNECT_FAILED,
    )

    assert interpretation.axes.pqc_support is PqcSupport.NOT_TESTABLE
    assert "classical key exchange was observed" not in interpretation.headline
    assert interpretation.headline == "PQC posture could not be tested."


def test_handshake_failure_without_hygiene_evidence_is_unknown() -> None:
    interpretation = build_interpretation(
        [
            _finding(
                "tls.hybrid.probe_failed",
                "tls.kex.probe_failed",
                Readiness.UNKNOWN,
            ),
            _finding(
                "tls.classical.control_rejected",
                "tls.kex.classical_control_rejected",
                Readiness.NOT_APPLICABLE,
            ),
        ],
        [],
        FailureCategory.TLS_HANDSHAKE_FAILED,
    )

    assert interpretation.hygiene_status is HygieneStatus.UNKNOWN
    assert interpretation.axes.protocol_hygiene is AxisStatus.UNKNOWN
    assert interpretation.display.current_hygiene == "Security hygiene could not be assessed"


def test_observed_legacy_hygiene_wins_over_handshake_failure() -> None:
    interpretation = build_interpretation(
        [
            _finding(
                "tls.hybrid.probe_failed",
                "tls.kex.probe_failed",
                Readiness.UNKNOWN,
            ),
            _finding(
                "tls.legacy.protocol_offered",
                "tls.legacy.protocol_offered",
                Readiness.CLASSICALLY_WEAK,
            ),
        ],
        [],
        FailureCategory.TLS_HANDSHAKE_FAILED,
    )

    assert interpretation.hygiene_status is HygieneStatus.ACTION_NEEDED
    assert interpretation.axes.protocol_hygiene is AxisStatus.ACTION_NEEDED
    assert interpretation.display.current_hygiene == "Protocol hardening is required"


def test_successful_retry_supersedes_retained_probe_failure() -> None:
    interpretation = build_interpretation(
        [
            _finding(
                "tls.hybrid.probe_failed",
                "tls.kex.probe_failed",
                Readiness.UNKNOWN,
            ),
            _finding(
                "tls.hybrid.negotiated_pq",
                "tls.kex.hybrid",
                Readiness.TRANSITIONAL_HYBRID,
            ),
        ],
        [],
        None,
    )

    assert interpretation.axes.pqc_support is PqcSupport.HYBRID_OBSERVED
    assert interpretation.hygiene_status is HygieneStatus.OK
    assert interpretation.axes.protocol_hygiene is AxisStatus.ACCEPTABLE
    assert interpretation.display.overall_status == "Hybrid PQC protection observed"


def test_interpretation_covers_positive_and_classical_paths() -> None:
    hybrid_legacy = build_interpretation(
        [
            _finding("tls.hybrid.negotiated_pq", "tls.kex.hybrid", Readiness.TRANSITIONAL_HYBRID),
            _finding(
                "tls.legacy.protocol_offered",
                "tls.legacy.protocol_offered",
                Readiness.CLASSICALLY_WEAK,
            ),
            _finding(
                "tls.cert.signature", "tls.cert.classical_signature", Readiness.QUANTUM_VULNERABLE
            ),
        ],
        [],
        None,
    )
    assert hybrid_legacy.axes.key_exchange is AxisStatus.HYBRID
    assert "deprecated_protocol_observed" in hybrid_legacy.reason_codes
    assert "legacy protocol" in hybrid_legacy.headline
    assert hybrid_legacy.hndl_exposure is HndlExposure.PROTECTED
    assert hybrid_legacy.hygiene_status is HygieneStatus.ACTION_NEEDED
    assert hybrid_legacy.display.overall_status == "Hybrid PQC protection with hardening required"
    assert (
        "Protected against harvest-now/decrypt-later" in hybrid_legacy.display.future_quantum_risk
    )

    pure = build_interpretation(
        [_finding("tls.pq.negotiated_pure", "tls.kex.pure_pq", Readiness.QUANTUM_SAFE)], [], None
    )
    assert pure.headline.startswith("Pure post-quantum")
    assert pure.hndl_exposure is HndlExposure.PROTECTED
    assert pure.hygiene_status is HygieneStatus.OK
    assert pure.display.overall_status == "Post-quantum protection observed"


def test_pure_pq_with_classical_fallback_is_protected_but_defeasible() -> None:
    interpretation = build_interpretation(
        [
            _finding("tls.pq.negotiated_pure", "tls.kex.pure_pq", Readiness.QUANTUM_SAFE),
            _finding(
                "tls.classical.negotiated_x25519",
                "tls.kex.classical",
                Readiness.QUANTUM_VULNERABLE,
            ),
        ],
        [],
        None,
    )

    assert interpretation.hndl_exposure is HndlExposure.PROTECTED_DEFEASIBLE
    assert interpretation.display.future_quantum_risk == (
        "Protected today, but a classical downgrade path remains"
    )
    assert interpretation.display.evaluation.hndl_risk == (
        "Protected by observed post-quantum key exchange, but a classical downgrade path remains"
    )
    assert interpretation.model_dump(mode="json")["hndl_exposure"] == "protected_defeasible"


def test_pure_pq_success_outweighs_a_failed_hybrid_probe_in_headline() -> None:
    interpretation = build_interpretation(
        [
            _finding("tls.hybrid.probe_failed", "tls.kex.probe_failed", Readiness.UNKNOWN),
            _finding("tls.pq.negotiated_pure", "tls.kex.pure_pq", Readiness.QUANTUM_SAFE),
        ],
        [],
        None,
    )

    assert interpretation.axes.pqc_support is PqcSupport.PURE_PQ_OBSERVED
    assert interpretation.headline == "Pure post-quantum key exchange was observed."
    assert "hybrid_probe_failed" not in interpretation.reason_codes


@pytest.mark.parametrize(
    ("finding_type", "readiness"),
    [
        ("ike.kex.classical", Readiness.QUANTUM_VULNERABLE),
        ("ike.kex.hybrid", Readiness.TRANSITIONAL_HYBRID),
        ("ike.kex.pure_pq", Readiness.QUANTUM_SAFE),
    ],
)
def test_ike_key_establishment_never_sets_global_hndl_posture(
    finding_type: str,
    readiness: Readiness,
) -> None:
    interpretation = build_interpretation(
        [_finding(finding_type, finding_type, readiness)],
        [],
        None,
        protocol="ike",
    )

    assert interpretation.hndl_exposure is HndlExposure.UNKNOWN


@pytest.mark.parametrize(
    (
        "explicit_protocol",
        "evidence_protocol",
        "finding_protocol",
        "finding_type",
        "readiness",
    ),
    [
        ("IKE", None, "tls", "ike.kex.hybrid", Readiness.TRANSITIONAL_HYBRID),
        (None, "ike", "tls", "ike.kex.classical", Readiness.QUANTUM_VULNERABLE),
        (None, None, "iKe", "ike.kex.hybrid", Readiness.TRANSITIONAL_HYBRID),
    ],
)
def test_ike_global_hndl_guard_uses_normalized_resolved_protocol(
    explicit_protocol: str | None,
    evidence_protocol: str | None,
    finding_protocol: str,
    finding_type: str,
    readiness: Readiness,
) -> None:
    evidence = (
        [
            Evidence(
                id="ev-ike-1",
                asset_id="asset-1",
                evidence_type="ike.proposal.selected",
                observation_type=ObservationType.OBSERVED,
                source="test",
                protocol=evidence_protocol,
            )
        ]
        if evidence_protocol is not None
        else []
    )
    interpretation = build_interpretation(
        [
            _finding(
                finding_type,
                finding_type,
                readiness,
                protocol=finding_protocol,
            )
        ],
        evidence,
        None,
        protocol=explicit_protocol,
    )

    assert interpretation.hndl_exposure is HndlExposure.UNKNOWN
    assert "IPsec tunnel exposure is unknown" in interpretation.display.future_quantum_risk
    assert (
        "IPsec tunnel exposure could not be determined"
        in interpretation.display.evaluation.hndl_risk
    )


def test_classical_only_is_at_risk_and_action_needed() -> None:
    interpretation = build_interpretation(
        [
            _finding(
                "tls.classical.negotiated_x25519",
                "tls.kex.classical",
                Readiness.QUANTUM_VULNERABLE,
            )
        ],
        [],
        None,
    )

    assert interpretation.hndl_exposure is HndlExposure.AT_RISK
    assert interpretation.hygiene_status is HygieneStatus.ACTION_NEEDED
    assert interpretation.display.overall_status == "Classical-only protection observed"

    classical = build_interpretation(
        [
            _finding(
                "tls.classical.negotiated_x25519", "tls.kex.classical", Readiness.QUANTUM_VULNERABLE
            )
        ],
        [],
        None,
    )
    assert classical.headline.startswith("Only classical")

    unknown = build_interpretation([], [], None)
    assert unknown.headline == "PQC posture is unknown."


def test_current_classical_protocol_is_not_deprecated_protocol_exposure() -> None:
    """TLS 1.2 classical KEX must not trigger legacy-protocol hygiene advice."""
    interpretation = build_interpretation(
        [
            _finding(
                "tls.classical.negotiated_x25519",
                "tls.kex.classical",
                Readiness.QUANTUM_VULNERABLE,
            ),
            _finding(
                "tls.classical.protocol_offered",
                "tls.kex.classical_protocol",
                Readiness.QUANTUM_VULNERABLE,
            ),
        ],
        [],
        None,
    )

    assert interpretation.axes.downgrade_resistance is AxisStatus.ACTION_NEEDED
    assert interpretation.axes.protocol_hygiene is AxisStatus.ACCEPTABLE
    assert "deprecated_protocol_observed" not in interpretation.reason_codes


def test_ssh_weak_posture_is_reflected_in_all_relevant_axes() -> None:
    """SSH findings must not produce a positive headline over a weak verdict."""
    interpretation = build_interpretation(
        [
            _finding("ssh.kex.hybrid_offered", "ssh.kex.hybrid", Readiness.TRANSITIONAL_HYBRID),
            _finding("ssh.hostkey.weak", "ssh.hostkey.weak", Readiness.CLASSICALLY_WEAK),
            _finding("ssh.transport.weak", "ssh.transport.weak", Readiness.CLASSICALLY_WEAK),
            _finding("ssh.terrapin.posture", "ssh.terrapin.posture", Readiness.NOT_APPLICABLE),
        ],
        [_ssh_evidence()],
        None,
    )

    assert interpretation.effective is Readiness.CLASSICALLY_WEAK
    assert interpretation.axes.authentication is AxisStatus.CLASSICAL
    assert interpretation.axes.downgrade_resistance is AxisStatus.ACTION_NEEDED
    assert interpretation.axes.protocol_hygiene is AxisStatus.ACTION_NEEDED
    assert interpretation.headline.startswith("Classically weak")


def test_ssh_hostkey_evidence_marks_classical_authentication_without_weak_finding() -> None:
    """A strong SSH host-key offer is still classical authentication."""
    interpretation = build_interpretation([], [_ssh_evidence()], None)

    assert interpretation.axes.authentication is AxisStatus.CLASSICAL


def test_shared_summary_builder_preserves_ike_posture() -> None:
    """Keep every scanner on one evidence-aware summary construction path."""
    target = ScanTarget(
        original_input="vpn.example",
        host="vpn.example",
        port=500,
        sni=None,
        scheme="ike",
        locator="ike://vpn.example:500",
    )
    evidence = Evidence(
        id="ev-1",
        asset_id="asset-1",
        evidence_type="ike.dh_group",
        observation_type=ObservationType.OBSERVED,
        source="test",
        protocol="ike",
    )
    finding = _finding(
        "ike.kex.classical",
        "ike.kex.classical",
        Readiness.QUANTUM_VULNERABLE,
        protocol="ike",
    )

    summary = build_scan_summary(target, [finding], [evidence], None, protocol="ike")

    assert summary.target == target.locator
    assert summary.finding_count == 1
    assert summary.readiness is Readiness.QUANTUM_VULNERABLE
    assert summary.interpretation is not None
    assert summary.interpretation.hndl_exposure is HndlExposure.UNKNOWN


def test_ike_display_keeps_exposed_key_establishment_visible() -> None:
    interpretation = build_interpretation(
        [
            _finding(
                "ike.kex.classical",
                "ike.kex.classical",
                Readiness.QUANTUM_VULNERABLE,
                protocol="ike",
            )
        ],
        [],
        None,
        protocol="ike",
    )

    assert interpretation.display.future_quantum_risk == (
        "IKE key establishment is exposed; IPsec tunnel exposure is unknown"
    )
    assert interpretation.display.evaluation.hndl_risk == (
        "IKE key establishment is exposed; IPsec tunnel exposure could not be determined"
    )
