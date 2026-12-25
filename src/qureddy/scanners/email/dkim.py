# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved signature → verifier verdict + method policy → one attributed finding."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.email import DNS_DKIM_SOURCE, OFFLINE_DKIM_SOURCE, DKIMAssessment
from qureddy.core.email_policy import key_policy, signing_policy
from qureddy.core.models import Confidence, Finding, Readiness, Severity

if TYPE_CHECKING:
    from qureddy.core.email import DKIMSignature, DKIMVerdict
    from qureddy.core.models import Asset

_SEVERITY = {
    "prohibited": Severity.HIGH,
    "below_recommendation": Severity.MEDIUM,
    "no_conflict": Severity.INFO,
    "unknown": Severity.INFO,
}


def _signature_severity(assessment: DKIMAssessment) -> Severity:
    """A failed check warrants review even when the key meets the method policy."""
    severity = _SEVERITY[assessment.policy]
    if assessment.verdict == "fail" and severity is Severity.INFO:
        return Severity.MEDIUM
    return severity


def assess_signature(sig: DKIMSignature) -> DKIMAssessment:
    """A prohibited digest takes precedence without discarding key-size evidence."""
    key = sig.public_key
    policy, reasons = signing_policy(sig.signature_algorithm, key)
    return DKIMAssessment(
        domain=sig.domain.lower(),
        selector=sig.selector.lower(),
        spki_sha256=key.spki_sha256 if key else None,
        verdict=sig.verdict,
        policy=policy,
        reasons=reasons,
    )


def _method_references(sig: DKIMSignature) -> tuple[str, ...]:
    """Keep the algorithm rule independent of the availability of a signing key."""
    if sig.signature_algorithm == "ed25519-sha256":
        return ("https://www.rfc-editor.org/rfc/rfc8463.html#section-3",)
    sections = []
    if sig.signature_algorithm in {"rsa-sha1", "rsa-sha256"}:
        sections.append("3.1")
    if sig.public_key and sig.public_key.algorithm == "RSA":
        sections.append("3.2")
    return tuple(f"https://www.rfc-editor.org/rfc/rfc8301.html#section-{s}" for s in sections)


def _title(sig: DKIMSignature, assessment: DKIMAssessment, status: str) -> str:
    """RFC 8301 §§3.1 and 3.2 can both apply to one reported signature."""
    key = sig.public_key
    label = f"{key.algorithm}-{key.bits}" if key else "key unavailable"
    # A prohibited digest takes precedence in the combined assessment. Keep
    # the independent key recommendation visible even in that case.
    policy, _ = key_policy(key)
    if policy == "prohibited":
        label += " below the 1024-bit minimum"
    elif policy == "below_recommendation":
        label += " below the 2048-bit recommendation"
    parts = [f"DKIM ({status})", assessment.domain, assessment.selector]
    if sig.signature_algorithm == "rsa-sha1":
        parts.append("RSA-SHA1 prohibited")
    parts.append(label)
    if assessment.policy in {"prohibited", "below_recommendation"}:
        parts.append("RFC 8301")
    return " · ".join(parts)


def _attribution(source: str, verdict: DKIMVerdict) -> tuple[str, str]:
    """Use the evidence source to distinguish local checks from imported claims."""
    if source == DNS_DKIM_SOURCE:
        return "Observed", f"DNS {verdict}"
    if source == OFFLINE_DKIM_SOURCE:
        return "Recorded", f"offline {verdict}"
    if verdict == "unchecked":
        return "Declared", "unchecked"
    return "Saved result for one", f"saved {verdict}"


def signature_record(
    sig: DKIMSignature, asset: Asset, ref: str, source: str, key_ref: str | None
) -> Finding:
    """One scoped conclusion retains the producer's claim and every applicable reason."""
    key = sig.public_key
    assessment = assess_signature(sig)
    origin, status = _attribution(source, assessment.verdict)
    material = f"Key owner {key.owner}. SPKI SHA-256 {key.spki_sha256}." if key else ""
    return Finding(
        id=ref,
        asset_id=asset.id,
        evidence_ids=(ref, key_ref) if key_ref else (ref,),
        rule_id="email.dkim.signature",
        finding_type="email.dkim.signature",
        title=_title(sig, assessment, status),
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
        references=_method_references(sig),
    )
