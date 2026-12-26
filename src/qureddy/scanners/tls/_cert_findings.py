# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Certificate evidence -> independent issuer signature and subject key usage findings.

Issue #226 correction: this is the certificate's *issuer* signature axis
(chain-of-trust), not a live-handshake authentication claim — see cert_sig.py's
docstring for why those are different operations that can use different
algorithms. This module closes the wiring gap: the detection logic
(cert_sig.py, issue #7) existed but nothing called it, so the scan never
reported this axis and output hardcoded a false "remain classical" assertion
regardless of what the cert actually used.

Readiness is deliberately Readiness.NOT_APPLICABLE for both outcomes
(NOT_APPLICABLE is the lowest-precedence tier in _summary.py's
scan_readiness rollup, so it can never override the key-exchange axis's
verdict) — formally combining both axes into a single verdict is
issue #166's "quantum_ready" tier, out of scope here. This only makes
the axis visible and honest, not blindly asserted.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from qureddy.core.algorithm_profile import AlgorithmProfile, classify_signature_algorithm
from qureddy.core.certificate import parse_openssl_date
from qureddy.core.certificate_strength import weak_certificate_key, weak_signature_digest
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
    FINDING_TYPE_CERTIFICATE_ROLE,
    FINDING_TYPE_CLASSICAL_SIGNATURE,
    FINDING_TYPE_EXPIRED_CERTIFICATE,
    FINDING_TYPE_MALFORMED_CERTIFICATE,
    FINDING_TYPE_NOT_YET_VALID_CERTIFICATE,
    FINDING_TYPE_PQ_SIGNATURE,
    FINDING_TYPE_UNSAFE_CA_CONSTRAINTS,
    FINDING_TYPE_WEAK_CERTIFICATE_KEY,
    FINDING_TYPE_WEAK_CERTIFICATE_SIGNATURE,
)
from qureddy.scanners.tls._cert_chain_findings import (
    _finding_copy,
    _finding_seed,
    chain_link_findings,
    subject_finding,
)
from qureddy.scanners.tls._cert_usage import usage_finding
from qureddy.scanners.tls.cert_sig import pqc_signature_standard

if TYPE_CHECKING:
    from qureddy.scanners.tls.cert_probe import CertificateInfo


def certificate_hygiene_findings(
    primary: Finding,
    _evidence: Evidence,
    certificate: CertificateInfo,
    *,
    now: datetime | None,
) -> tuple[Finding, ...]:
    """Build all secondary findings for one safely parsed certificate."""
    findings: list[Finding] = []
    weak = _weak_signature_finding(primary, certificate, certificate.signature_algorithm.lower())
    if weak is not None:
        findings.append(weak)
    findings.extend(_validity_findings(primary, certificate, now=now))
    weak_key = _weak_key_finding(primary, certificate)
    if weak_key is not None:
        findings.append(weak_key)
    ca_constraints = _unsafe_ca_constraints_finding(primary, certificate)
    if ca_constraints is not None:
        findings.append(ca_constraints)
    role = _certificate_role_finding(primary, certificate)
    if role is not None:
        findings.append(role)
    return tuple(findings)


# Named once here (the module that owns these finding_type values) so
# Rich4's lookup can import them instead of re-typing the literal
# strings in a second place, where they could silently drift out of
# sync with a rename here.
def evidence_from_certificate(
    asset: Asset, certificate: CertificateInfo | None, *, runtime: str | None = None
) -> Evidence:
    """One Evidence record for the cert axis — present even when the fetch failed.

    `certificate is None` means the independent cert probe didn't
    produce a usable PEM (timeout, connection refused, etc.) — still
    worth recording as "not inspected", per the issue's own guidance:
    never assert "classical" when the cert was never actually looked at.
    """
    if certificate is None:
        return Evidence(
            id=new_id("ev"),
            asset_id=asset.id,
            evidence_type="tls.cert.signature",
            observation_type=ObservationType.NOT_TESTABLE,
            source="qureddy.scanners.tls.cert_probe",
            runtime=runtime,
            notes=("certificate not fetched or unparseable",),
        )
    profile = classify_signature_algorithm(certificate.signature_algorithm) or AlgorithmProfile(
        "signature", None
    )
    return Evidence(
        id=new_id("ev"),
        asset_id=asset.id,
        evidence_type="tls.cert.signature",
        observation_type=ObservationType.OBSERVED,
        source="qureddy.scanners.tls.cert_sig",
        runtime=runtime,
        algorithm=certificate.signature_algorithm,
        primitive=profile.primitive,
        parameter_set_identifier=profile.parameter_set_identifier,
        nist_quantum_security_level=profile.nist_quantum_security_level,
        key_bits=certificate.verified_signer_bits,
        notes=(f"signature algorithm: {certificate.signature_algorithm}",),
        certificate_record=certificate,
    )


def _certificate_label(certificate: CertificateInfo) -> str:
    """Use the wire position for TLS and the recorded role for offline PEM blocks."""
    if certificate.chain and certificate.chain.wire_index:
        return f"Certificate chain[{certificate.chain.wire_index}]"
    if certificate.chain is None and certificate.source_path:
        return {
            "leaf": "Leaf certificate",
            "intermediate": "Intermediate certificate",
            "ca": "CA certificate",
            "root": "Root certificate",
        }.get(certificate.certificate_role or "", "Certificate")
    return "Leaf certificate"


def finding_from_certificate(
    asset: Asset, evidence: Evidence, certificate: CertificateInfo | None
) -> Finding | None:
    """A Finding reporting the cert axis, or None when the cert wasn't inspected.

    No Finding on a failed/missing fetch (evidence above already
    records that) — a finding implies a real observation to act on.
    """
    if certificate is None or certificate.signature_algorithm == "UNKNOWN":
        return None
    pq = certificate.is_post_quantum_signature
    return Finding(
        id=new_id("finding"),
        asset_id=asset.id,
        evidence_ids=(evidence.id,),
        rule_id="tls.cert.signature_algorithm",
        finding_type=FINDING_TYPE_PQ_SIGNATURE if pq else FINDING_TYPE_CLASSICAL_SIGNATURE,
        title=(
            f"Certificate issuer signature: {certificate.signature_algorithm}"
            + (" (post-quantum)" if pq else " (classical)")
        ),
        description=(
            f"{_certificate_label(certificate)} subject={certificate.subject!r} was issued using "
            f"{certificate.signature_algorithm} as the CA/issuer signature over "
            "the certificate. "
            + (
                "This is a NIST-standardized post-quantum signature algorithm "
                f"({pqc_signature_standard(certificate.signature_algorithm)}). "
                if pq
                else "This is a classical (non-post-quantum) signature algorithm. "
            )
            + "This describes the certificate's chain-of-trust signature only — "
            "it is NOT the live TLS handshake's authentication signature "
            "(CertificateVerify), which uses the leaf's own key and can use a "
            "different algorithm (issue #226)."
        ),
        severity=Severity.INFO,
        readiness=Readiness.NOT_APPLICABLE,
        confidence=Confidence.HIGH,
        runtime=evidence.runtime,
        algorithm=evidence.algorithm,
        primitive=evidence.primitive,
        parameter_set_identifier=evidence.parameter_set_identifier,
        nist_quantum_security_level=evidence.nist_quantum_security_level,
        key_size=evidence.key_bits,
        classical_security_level=evidence.classical_security_level,
        oid=evidence.oid,
        classification_status=evidence.classification_status,
    )


def findings_from_certificate(
    asset: Asset,
    evidence: Evidence,
    certificate: CertificateInfo | None,
    *,
    now: datetime | None = None,
) -> tuple[Finding, ...]:
    """Return the certificate signature axis plus independently actionable hygiene findings."""
    if certificate is None:
        return ()
    primary = finding_from_certificate(asset, evidence, certificate)
    findings: tuple[Finding, ...] = ()
    if primary is not None:
        findings = (primary, *certificate_hygiene_findings(primary, evidence, certificate, now=now))
    # The subject's permitted uses are readable even when the issuer signature is unknown.
    if incompatible := usage_finding(asset, evidence):
        findings += (incompatible,)
    if certificate.chain and certificate.chain.wire_index:
        label = f"chain[{certificate.chain.wire_index}] {certificate.subject}"
        return tuple(
            item.model_copy(update={"title": f"{label} — {item.title}"}) for item in findings
        )
    return findings


def findings_from_certificate_chain(
    asset: Asset,
    records: Sequence[tuple[Evidence, CertificateInfo]],
    *,
    now: datetime | None = None,
) -> tuple[Finding, ...]:
    """Return per-certificate findings plus already-ordered chain-link findings."""
    findings = tuple(
        finding
        for evidence, certificate in records
        for finding in findings_from_certificate(asset, evidence, certificate, now=now)
    )
    return findings + chain_link_findings(asset, records)


def malformed_certificate_finding(asset: Asset, evidence: Evidence, reason: str) -> Finding:
    """Build a finding for a certificate file that could not produce metadata."""
    return _finding_copy(
        _finding_seed(asset, evidence, None),
        rule_id="tls.cert.malformed",
        finding_type=FINDING_TYPE_MALFORMED_CERTIFICATE,
        title="Malformed certificate",
        description=f"The certificate could not be safely classified: {reason}.",
        severity=Severity.HIGH,
        readiness=Readiness.UNKNOWN,
    )


def _weak_signature_finding(
    primary: Finding, certificate: CertificateInfo, signature: str
) -> Finding | None:
    """Build a hygiene finding for a deprecated or broken issuer signature."""
    if not weak_signature_digest(signature, certificate.signature_hash):
        return None
    return _finding_copy(
        primary,
        rule_id="tls.cert.weak_signature_algorithm",
        finding_type=FINDING_TYPE_WEAK_CERTIFICATE_SIGNATURE,
        title=f"Weak certificate issuer signature: {certificate.signature_algorithm}",
        description=(
            f"{_certificate_label(certificate)} subject={certificate.subject!r} uses "
            f"{certificate.signature_algorithm}, which is deprecated or collision-broken "
            "for certificate issuer signatures. Replace the certificate chain with a "
            "SHA-2-or-stronger signature algorithm."
        ),
        severity=Severity.CRITICAL if "md5" in signature else Severity.HIGH,
        readiness=Readiness.CLASSICALLY_WEAK,
    )


def _expired_certificate_finding(
    primary: Finding, certificate: CertificateInfo, *, now: datetime | None
) -> Finding | None:
    """Build a hygiene finding when the observed certificate is expired."""
    not_after = parse_openssl_date(certificate.not_after)
    comparison_time = now or datetime.now(UTC)
    if not_after is None or not_after >= comparison_time:
        return None
    return primary.model_copy(
        update={
            "id": new_id("finding"),
            "rule_id": "tls.cert.expired",
            "finding_type": FINDING_TYPE_EXPIRED_CERTIFICATE,
            "title": "Expired TLS certificate",
            "description": (
                f"{_certificate_label(certificate)} subject={certificate.subject!r} expired at "
                f"{not_after.isoformat()}. Replace it before relying on this endpoint."
            ),
            "severity": Severity.HIGH,
            "readiness": Readiness.CLASSICALLY_WEAK,
        }
    )


def _validity_findings(
    primary: Finding, certificate: CertificateInfo, *, now: datetime | None
) -> tuple[Finding, ...]:
    """Return malformed, expired, or not-yet-valid findings from the validity interval."""
    not_before = parse_openssl_date(certificate.not_before)
    not_after = parse_openssl_date(certificate.not_after)
    if not_before is None or not_after is None:
        return (
            _finding_copy(
                primary,
                rule_id="tls.cert.malformed",
                finding_type=FINDING_TYPE_MALFORMED_CERTIFICATE,
                title="Malformed certificate metadata",
                description="The certificate metadata could not be safely classified: validity interval is malformed.",
                severity=Severity.HIGH,
                readiness=Readiness.UNKNOWN,
            ),
        )
    comparison_time = now or datetime.now(UTC)
    findings: list[Finding] = []
    expired = _expired_certificate_finding(primary, certificate, now=comparison_time)
    if expired is not None:
        findings.append(expired)
    if not_before > comparison_time:
        findings.append(
            _finding_copy(
                primary,
                rule_id="tls.cert.not_yet_valid",
                finding_type=FINDING_TYPE_NOT_YET_VALID_CERTIFICATE,
                title="TLS certificate is not yet valid",
                description=(
                    f"{_certificate_label(certificate)} subject={certificate.subject!r} becomes valid at "
                    f"{not_before.isoformat()}."
                ),
                severity=Severity.HIGH,
                readiness=Readiness.CLASSICALLY_WEAK,
            )
        )
    return tuple(findings)


def _weak_key_finding(primary: Finding, certificate: CertificateInfo) -> Finding | None:
    """Build a finding for asymmetric keys below conservative public-key floors."""
    algorithm = (certificate.public_key_algorithm or "").casefold()
    bits = certificate.public_key_bits
    if not weak_certificate_key(algorithm, bits):
        return None
    return _finding_copy(
        subject_finding(primary, certificate),
        rule_id="tls.cert.weak_key",
        finding_type=FINDING_TYPE_WEAK_CERTIFICATE_KEY,
        title="Weak certificate public key",
        description=(
            f"Certificate subject={certificate.subject!r} uses "
            f"{certificate.public_key_algorithm} with {bits} bits, below the minimum "
            "accepted public-key strength."
        ),
        severity=Severity.HIGH,
        readiness=Readiness.CLASSICALLY_WEAK,
    )


def _unsafe_ca_constraints_finding(
    primary: Finding, certificate: CertificateInfo
) -> Finding | None:
    """Detect disagreement between Basic Constraints and the classified certificate role."""
    role = (certificate.certificate_role or "").casefold()
    expected_ca = role in {"ca", "root", "intermediate"}
    if certificate.is_ca is None or not role or certificate.is_ca == expected_ca:
        return None
    return _finding_copy(
        primary,
        rule_id="tls.cert.unsafe_ca_constraints",
        finding_type=FINDING_TYPE_UNSAFE_CA_CONSTRAINTS,
        title="Unsafe certificate CA constraints",
        description=(
            f"Certificate subject={certificate.subject!r} is classified as {role!r}, "
            f"but Basic Constraints reports CA:{str(certificate.is_ca).upper()}."
        ),
        severity=Severity.HIGH,
        readiness=Readiness.CLASSICALLY_WEAK,
    )


def _certificate_role_finding(primary: Finding, certificate: CertificateInfo) -> Finding | None:
    """Build an informational finding that makes CA/intermediate/root roles explicit."""
    role = (certificate.certificate_role or "").casefold()
    if role == "ca" and certificate.is_self_signed is True:
        role = "root"
    if role not in {"leaf", "intermediate", "ca", "root"}:
        return None
    return _finding_copy(
        primary,
        rule_id=f"tls.cert.role.{role}",
        finding_type=FINDING_TYPE_CERTIFICATE_ROLE,
        title=f"Certificate role: {role}",
        description=f"Certificate subject={certificate.subject!r} is classified as a {role} certificate.",
        severity=Severity.INFO,
        readiness=Readiness.NOT_APPLICABLE,
    )
