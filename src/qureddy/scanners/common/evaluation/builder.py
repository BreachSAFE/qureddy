# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Normalized posture facts -> scoped assessment text for every report."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.evaluation import PostureEvaluation
from qureddy.core.models import AxisStatus, HndlExposure, HygieneStatus, PqcSupport
from qureddy.core.vocabulary import SIGNATURE_ONLY_PROTOCOLS
from qureddy.scanners.common.signature_posture import signature_only_ciso_text

if TYPE_CHECKING:
    from qureddy.scanners.common.evaluation.facts import PostureFacts


def _ike_hndl_risk(support: PqcSupport) -> str:
    """Separate handshake observations from unmeasured IPsec traffic."""
    if support is PqcSupport.CLASSICAL_ONLY_OBSERVED:
        return "IKE key establishment is exposed; IPsec tunnel exposure could not be determined"
    if support in {PqcSupport.HYBRID_OBSERVED, PqcSupport.PURE_PQ_OBSERVED}:
        return (
            "IKE key establishment has post-quantum protection; "
            "IPsec tunnel exposure could not be determined"
        )
    return "IKE key-establishment exposure and IPsec tunnel exposure could not be determined"


def _hndl_risk(facts: PostureFacts) -> str:
    if facts.protocol == "tls" and facts.hndl_exposure in {
        HndlExposure.AT_RISK,
        HndlExposure.PROTECTED_DEFEASIBLE,
    }:
        exchange = "X25519-only" if facts.classical_alternative == "X25519" else "classical"
        return (
            "A sufficiently powerful quantum computer could decrypt traffic "
            f"recorded from {exchange} sessions."
        )
    if facts.protocol in SIGNATURE_ONLY_PROTOCOLS:
        return "Wallet signatures do not establish traffic confidentiality."
    if facts.protocol == "ike" and facts.hndl_exposure is HndlExposure.UNKNOWN:
        return _ike_hndl_risk(facts.support)
    return {
        HndlExposure.AT_RISK: "At risk of harvest-now/decrypt-later exposure",
        HndlExposure.PROTECTED_DEFEASIBLE: (
            "Protected by observed post-quantum key exchange, "
            "but a classical downgrade path remains"
        ),
        HndlExposure.PROTECTED: "Protected against observed harvest-now/decrypt-later exposure",
    }.get(facts.hndl_exposure, "Exposure could not be determined")


def _summary(facts: PostureFacts) -> str:
    """A session log establishes authentication while traffic needs separate evidence."""
    if facts.ike_installed:
        return (
            "This client has an installed ESP Child SA for the endpoint. "
            "The discovery status describes the separate probes sent during this scan."
        )
    if facts.ike_sessions:
        return (
            "The strongSwan logs record peer authentication and ESP Child SA establishment. "
            "Check IPsec counters on both peers to confirm traffic."
        )
    return _discovery_summary(facts)


def _discovery_summary(facts: PostureFacts) -> str:
    protocol = facts.protocol.upper()
    if facts.account_without_key:
        return _no_key_summary(facts)
    if facts.support is PqcSupport.HYBRID_OBSERVED and facts.negotiated_algorithm:
        if facts.classical_alternative:
            return (
                f"The server accepted {facts.negotiated_algorithm} and "
                f"{facts.classical_alternative} in separate {protocol} connections."
            )
        return f"{protocol} hybrid post-quantum protection was observed."
    if facts.support is PqcSupport.PURE_PQ_OBSERVED:
        return f"{protocol} pure post-quantum protection was observed."
    if facts.support is PqcSupport.CLASSICAL_ONLY_OBSERVED:
        return _classical_summary(facts, protocol)
    return f"{protocol} post-quantum protection could not be confirmed."


def _no_key_summary(facts: PostureFacts) -> str:
    """A contract account holds no externally owned key, so it has none to expose."""
    return (
        f"This {facts.protocol.upper()} address holds no key of its own. Its owner and "
        "upgrade keys are held elsewhere and were not examined."
    )


def _classical_summary(facts: PostureFacts, protocol: str) -> str:
    """Word the classical-only case for the surface the protocol actually has."""
    if facts.protocol in SIGNATURE_ONLY_PROTOCOLS:
        # These protocols negotiate nothing, so "key exchange" would name a step
        # that never runs. The signing algorithm is the whole surface.
        algorithm = facts.negotiated_algorithm or "a classical algorithm"
        return (
            f"{protocol} accounts sign with {algorithm}, which meets no NIST post-quantum category."
        )
    if facts.hndl_exposure is HndlExposure.UNKNOWN:
        if protocol == "IKE":
            return (
                "The responder reported classical IKE key exchange. "
                "Overall IPsec HNDL exposure could not be determined because "
                "the scan ends before authentication and tunnel establishment."
            )
        return (
            f"Only classical {protocol} key exchange was observed. "
            f"Overall {protocol} HNDL exposure could not be determined."
        )
    return (
        f"Only classical {protocol} key exchange was observed. "
        "The endpoint remains exposed to harvest-now/decrypt-later risk."
    )


def _protection(facts: PostureFacts) -> str:
    if facts.account_without_key:
        return "No key material is held at this address"
    return {
        PqcSupport.HYBRID_OBSERVED: "Hybrid post-quantum protection observed",
        PqcSupport.PURE_PQ_OBSERVED: "Pure post-quantum protection observed",
        PqcSupport.CLASSICAL_ONLY_OBSERVED: "Only classical protection observed",
    }.get(facts.support, "Post-quantum protection could not be confirmed")


def _classical_action(facts: PostureFacts) -> str:
    """Name the migration action for a classical-only protocol surface."""
    if facts.protocol == "tls":
        if facts.tls13_negotiated:
            return (
                "Configure TLS 1.3 to prefer the hybrid group X25519MLKEM768. "
                "Verify that clients negotiate it before requiring hybrid key exchange."
            )
        return "Enable TLS 1.3 with X25519MLKEM768 and verify that clients negotiate it."
    if facts.protocol == "ike":
        return (
            "Use IKEv2 and remove weak transforms. Evaluate an additional key exchange "
            "under RFC 9370 or post-quantum preshared keys under RFC 8784, then re-scan."
        )
    return f"Enable hybrid post-quantum protection for {facts.protocol.upper()} and re-run."


def _action(facts: PostureFacts) -> str:
    """A TLS path and the endpoint's other accepted paths are separate observations."""
    signature = signature_only_ciso_text(
        protocol=facts.protocol, account_without_key=facts.account_without_key
    )
    if signature:
        return signature[1]
    if facts.support in {PqcSupport.HYBRID_OBSERVED, PqcSupport.PURE_PQ_OBSERVED}:
        if facts.classical_alternative:
            return (
                "Require TLS 1.3 with hybrid or post-quantum key exchange. Disable classical-only groups."
                if facts.protocol == "tls"
                else "Restrict classical fallback where compatible and continue monitoring."
            )
        if facts.protocol == "tls" and facts.fallback_status is not AxisStatus.ACCEPTABLE:
            return "Verify whether the endpoint accepts classical fallback."
        return "Continue monitoring negotiated post-quantum protection."
    if facts.support is PqcSupport.CLASSICAL_ONLY_OBSERVED:
        return _classical_action(facts)
    return (
        "Resolve the scan failure and re-run the assessment."
        if facts.support is PqcSupport.NOT_TESTABLE
        else "Resolve probe limitations and re-run the assessment."
    )


def _hardening(facts: PostureFacts) -> str:
    """Present-day hygiene, or an empty string where the axis does not apply.

    A chain account has no protocol to harden. Its present-day question is
    whether a signing defect makes the key derivable today, which the defect
    findings answer, so "Protocol hardening is required" named a control that
    does not exist and a reader who knows the chain can see that.
    """
    if facts.protocol in SIGNATURE_ONLY_PROTOCOLS:
        return ""
    status = facts.protocol_hygiene or facts.hygiene_status
    if status in {AxisStatus.ACTION_NEEDED, HygieneStatus.ACTION_NEEDED, HygieneStatus.WEAK}:
        return "Protocol hardening is required"
    if status in {AxisStatus.ACCEPTABLE, HygieneStatus.OK}:
        return "No immediate protocol hardening issue identified"
    return "Hardening posture could not be assessed"


def _exchange_observations(facts: PostureFacts, protocol: str) -> list[str]:
    """Keep a completed session distinct from a pre-authentication selection."""
    observed: list[str] = []
    if facts.ike_installed:
        observed.append(f"Installed ESP Child SAs on this client: {facts.ike_installed}")
    elif facts.ike_sessions:
        observed.append(f"Established sessions in strongSwan logs: {facts.ike_sessions}")
    elif facts.negotiated_algorithm and facts.protocol not in SIGNATURE_ONLY_PROTOCOLS:
        if protocol == "IKE":
            observed.append(
                f"IKE Main Mode selected {facts.negotiated_algorithm} before authentication"
            )
        else:
            observed.append(f"{protocol} negotiated {facts.negotiated_algorithm}")
    return observed


def build_evaluation(
    facts: PostureFacts, *, priority_action: str | None = None
) -> PostureEvaluation:
    """Build CISO language from normalized protocol facts."""
    protocol = facts.protocol.upper()
    observed = _exchange_observations(facts, protocol)
    if facts.classical_alternative:
        observed.append(f"Classical alternative accepted: {facts.classical_alternative}")
    if facts.certificate_chain_signature:
        observed.append(
            f"Classical certificate-chain issuer signature: {facts.certificate_chain_signature}"
        )
    # A mixed inventory can include both selected and offered transforms.
    verb = "reported" if protocol == "IKE" and facts.negotiated_algorithm else "offered"
    observed.extend(f"{protocol} weak algorithm {verb}: {name}" for name in facts.weak_algorithms)
    return PostureEvaluation(
        summary=_summary(facts),
        hndl_risk=_hndl_risk(facts),
        protection=_protection(facts),
        hardening=_hardening(facts),
        recommended_action=priority_action or _action(facts),
        observed_facts=tuple(observed),
    )
