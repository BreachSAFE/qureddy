# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved signature → verifier verdict + method policy → one attributed finding."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from qureddy.core.email import OFFLINE_DKIM_SOURCE, DKIMAssessment
from qureddy.core.models import Confidence, Finding, Readiness, Severity

if TYPE_CHECKING:
    from qureddy.core.email import DKIMExpiry, DKIMPolicy, DKIMSignature, DKIMVerdict, SigningKey
    from qureddy.core.models import Asset

_RSA_MINIMUM = 1024
_RSA_RECOMMENDED = 2048
_SEVERITY = {
    "prohibited": Severity.HIGH,
    "below_recommendation": Severity.MEDIUM,
    "no_conflict": Severity.INFO,
    "unknown": Severity.INFO,
}


@dataclass(frozen=True)
class SignatureEligibility:
    """Claims supported by one signature. Its evidence source retains the attribution."""

    eligible: bool
    aligned: bool
    full_body: bool
    expiry: DKIMExpiry


def signature_eligibility(sig: DKIMSignature, assessment: DKIMAssessment) -> SignatureEligibility:
    """Evaluate one finding against its linked evidence without combining signers.

    A validated pass covers From. Exact domain equality does not establish delegated
    authority. An l= limit, including zero, leaves full canonicalized coverage unknown.
    """
    expiry = sig.expiry
    eligible = (
        sig.verified is True
        and assessment.verdict == "pass"
        and assessment.policy == "no_conflict"
        and sig.public_key is not None
        and sig.public_key.spki_sha256 == assessment.spki_sha256
        and sig.domain.lower() == assessment.domain
        and sig.selector.lower() == assessment.selector
        and expiry in {"not_set", "valid"}
    )
    return SignatureEligibility(
        eligible=eligible,
        aligned=eligible and sig.from_domain_match,
        full_body=eligible and sig.body_length_limit is None,
        expiry=expiry,
    )


def _signature_severity(assessment: DKIMAssessment) -> Severity:
    """A failed check warrants review even when the key meets the method policy."""
    severity = _SEVERITY[assessment.policy]
    if assessment.verdict == "fail" and severity is Severity.INFO:
        return Severity.MEDIUM
    return severity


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
        severity=_signature_severity(assessment),
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.MEDIUM,
        protocol="email",
        algorithm=sig.signature_algorithm,
        primitive="signature",
        key_size=key.bits if key else None,
        dkim=assessment,
        references=_method_references(sig, assessment),
    )
