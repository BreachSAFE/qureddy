# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved signature → verifier verdict + method policy → one attributed finding."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.email import OFFLINE_DKIM_SOURCE, DKIMAssessment
from qureddy.core.asset_verdicts import public_key_verdict
from qureddy.core.models import Confidence, Finding, Readiness, Severity

if TYPE_CHECKING:
    from qureddy.core.email import DKIMPolicy, DKIMSignature, DKIMVerdict, SigningKey
    from qureddy.core.models import Asset

_RSA_MINIMUM = 1024
_RSA_RECOMMENDED = 2048
_POLICY_SEVERITY = {
    "prohibited": Severity.HIGH,
    "below_recommendation": Severity.MEDIUM,
    "no_conflict": Severity.INFO,
    "unknown": Severity.INFO,
}
_VERDICT_SEVERITY = {
    "fail": Severity.HIGH,
    "permerror": Severity.HIGH,
    "temperror": Severity.MEDIUM,
}
_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _combined_severity(policy: str, verdict: str) -> Severity:
    """RFC 6376 §6.1: Failed verification is a security signal, not informational."""
    policy_sev = _POLICY_SEVERITY.get(policy, Severity.INFO)
    verdict_sev = _VERDICT_SEVERITY.get(verdict, Severity.INFO)
    if _SEVERITY_ORDER.index(verdict_sev) > _SEVERITY_ORDER.index(policy_sev):
        return verdict_sev
    return policy_sev


def _key_policy(key: SigningKey | None) -> tuple[DKIMPolicy, tuple[str, ...]]:
    """RFC 8301 §3.2 sizes apply only to RSA. Ed25519 size is checked at import."""
    if key is None:
        return "unknown", ("No observed public key. Key size unknown.",)
    if key.algorithm == "RSA":
        if key.bits < _RSA_MINIMUM:
            return "prohibited", ("RFC 8301 §3.2 prohibits RSA below 1024 bits.",)
        if key.bits < _RSA_RECOMMENDED:
            return "below_recommendation", ("RFC 8301 §3.2 recommends at least 2048 RSA bits.",)
    return "no_conflict", ()


def assess_signature(sig: DKIMSignature) -> DKIMAssessment:
    """A prohibited digest takes precedence without discarding key-size evidence."""
    key = sig.public_key
    policy, reasons = _key_policy(key)
    if sig.signature_algorithm == "rsa-sha1":
        policy = "prohibited"
        reasons = ("RFC 8301 §3.1 prohibits RSA-SHA1.", *reasons)
    return DKIMAssessment(
        domain=sig.domain.lower(),
        selector=sig.selector.lower(),
        spki_sha256=key.spki_sha256 if key else None,
        verdict=sig.verdict,
        policy=policy,
        reasons=reasons,
    )


def _method_references(sig: DKIMSignature, assessment: DKIMAssessment) -> tuple[str, ...]:
    """The saved signature identifies the method even when no key was retrieved."""
    if sig.signature_algorithm == "ed25519-sha256":
        return ("https://www.rfc-editor.org/rfc/rfc8463.html#section-3",)
    if assessment.reasons:
        return ("https://www.rfc-editor.org/rfc/rfc8301.html#section-3",)
    return ()


def _attribution(source: str, verdict: DKIMVerdict) -> tuple[str, str]:
    """Use the evidence source to distinguish local checks from imported claims."""
    if source == OFFLINE_DKIM_SOURCE:
        return "Recorded", f"offline {verdict}"
    if verdict == "unchecked":
        return "Declared", "unchecked"
    return "Saved result for one", f"saved {verdict}"


def _dkim_readiness(key: SigningKey | None, algorithm: str) -> Readiness:
    """Derive readiness from DKIM key algorithm (#1640)."""
    if key is None:
        return Readiness.UNKNOWN
    # Ed25519 is currently not post-quantum but is a strong classical algorithm
    # RSA keys use public_key_verdict for readiness
    is_pq = False  # Neither RSA nor Ed25519 is post-quantum
    return public_key_verdict(key.algorithm, key.bits, post_quantum=is_pq)[0]


def signature_record(sig: DKIMSignature, asset: Asset, ref: str, source: str) -> Finding:
    """One scoped conclusion retains the producer's claim and every applicable reason."""
    key = sig.public_key
    assessment = assess_signature(sig)
    origin, status = _attribution(source, assessment.verdict)
    label = f"{key.algorithm}-{key.bits}" if key else "key unavailable"
    material = f"Key owner {key.owner}. SPKI SHA-256 {key.spki_sha256}." if key else ""
    return Finding(
        id=ref,
        asset_id=asset.id,
        evidence_ids=(ref,),
        rule_id="email.dkim.signature",
        finding_type="email.dkim.signature",
        title=(f"DKIM ({status}) · {assessment.domain} · {assessment.selector} · {label}"),
        description=(
            f"{origin} {sig.signature_algorithm} signature. {sig.result_label(source)}. "
            f"DKIM policy {assessment.policy}. {assessment.explanation} {material}"
        ).rstrip(),
        severity=_combined_severity(assessment.policy, assessment.verdict),
        readiness=_dkim_readiness(key, sig.signature_algorithm),
        confidence=Confidence.MEDIUM,
        protocol="email",
        algorithm=sig.signature_algorithm,
        primitive="signature",
        key_size=key.bits if key else None,
        dkim=assessment,
        references=_method_references(sig, assessment),
    )
