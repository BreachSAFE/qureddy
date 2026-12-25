# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved signature → verifier verdict + method policy → one attributed finding."""

from __future__ import annotations

from typing import TYPE_CHECKING

from qureddy.core.email import OFFLINE_DKIM_SOURCE, DKIMAssessment
from qureddy.core.models import Confidence, Finding, Readiness, Severity

if TYPE_CHECKING:
    from qureddy.core.email import DKIMSignature
    from qureddy.core.models import Asset

_RSA_MINIMUM = 1024
_RSA_RECOMMENDED = 2048
_SEVERITY = {
    "prohibited": Severity.HIGH,
    "below_recommendation": Severity.MEDIUM,
    "no_conflict": Severity.INFO,
    "unknown": Severity.INFO,
}


def assess_signature(sig: DKIMSignature) -> DKIMAssessment:
    """Apply RFC 8301 §3 RSA rules after receipt validation of RFC 8463 §3 key sizes."""
    key = sig.public_key
    mandatory = []
    advisory = []
    if sig.signature_algorithm == "rsa-sha1":
        mandatory.append("RFC 8301 §3.1 prohibits RSA-SHA1.")
    if key is None:
        advisory.append("No observed public key. Key size unknown.")
    elif key.algorithm == "RSA":
        if key.bits < _RSA_MINIMUM:
            mandatory.append("RFC 8301 §3.2 prohibits RSA below 1024 bits.")
        elif key.bits < _RSA_RECOMMENDED:
            advisory.append("RFC 8301 §3.2 recommends at least 2048 RSA bits.")
    return DKIMAssessment(
        domain=sig.domain.lower(),
        selector=sig.selector.lower(),
        spki_sha256=key.spki_sha256 if key else None,
        verdict=sig.verdict,
        policy=(
            "prohibited"
            if mandatory
            else "unknown"
            if key is None
            else "below_recommendation"
            if advisory
            else "no_conflict"
        ),
        reasons=tuple(mandatory + advisory),
    )


def _method_references(sig: DKIMSignature, assessment: DKIMAssessment) -> tuple[str, ...]:
    """The saved signature identifies the method even when no key was retrieved."""
    if sig.signature_algorithm == "ed25519-sha256":
        return ("https://www.rfc-editor.org/rfc/rfc8463.html#section-3",)
    if assessment.reasons:
        return ("https://www.rfc-editor.org/rfc/rfc8301.html#section-3",)
    return ()


def signature_record(sig: DKIMSignature, asset: Asset, ref: str, source: str) -> Finding:
    """One scoped conclusion retains the producer's claim and every applicable reason."""
    key = sig.public_key
    assessment = assess_signature(sig)
    unchecked = assessment.verdict == "unchecked"
    origin = "Declared" if unchecked else "Saved result for one"
    status = "unchecked" if unchecked else f"saved {assessment.verdict}"
    if source == OFFLINE_DKIM_SOURCE:
        origin, status = "Recorded", f"offline {assessment.verdict}"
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
        severity=_SEVERITY[assessment.policy],
        readiness=Readiness.UNKNOWN,
        confidence=Confidence.MEDIUM,
        protocol="email",
        algorithm=sig.signature_algorithm,
        primitive="signature",
        key_size=key.bits if key else None,
        dkim=assessment,
        references=_method_references(sig, assessment),
    )
