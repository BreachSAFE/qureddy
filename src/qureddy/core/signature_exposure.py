# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Observed signing methods → role-specific forgery exposure, independent of decryption.

A successful check describes one signature today. It cannot turn a classical
algorithm into a post-quantum one. An offer or declaration never proves use.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field

from .algorithm_profile import classify_signature_algorithm
from .email import DNS_DKIM_SOURCE, OFFLINE_DKIM_SOURCE, DKIMSignature
from .email_scope import observed_arc, scoped_observations
from .vocabulary import WALLET_SIGNATURE_EVIDENCE, ObservationType

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from .models import Evidence, Finding, ScanSummary

type _Role = Literal[
    "dkim",
    "arc_seal",
    "arc_message",
    "indexer_certificate_issuer",
    "certificate_issuer",
    "wallet_signing_scheme",
    "dnssec_rrsig",
    "ssh_host_key",
    "tls_handshake",
]
_ROLE_LABELS: dict[_Role, str] = {
    "dkim": "DKIM",
    "arc_seal": "ARC seal",
    "arc_message": "ARC message",
    "indexer_certificate_issuer": "Indexer certificate issuer",
    "certificate_issuer": "Certificate issuer",
    "wallet_signing_scheme": "Wallet signing scheme",
    "dnssec_rrsig": "DNSSEC RRSIG",
    "ssh_host_key": "SSH host key",
    "tls_handshake": "TLS handshake",
}

type _Basis = Literal["observed", "offered", "declared", "verified", "reported", "inferred"]
type _Status = Literal["classical", "post_quantum", "unknown"]

# IANA DNSSEC Algorithm Numbers. Exclude key agreement, private and reserved codes.
_DNS_CLASSICAL = frozenset({1, 3, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16, 17, 23})


class SignatureExposure(BaseModel):
    """One public signature observation and its original evidence reference."""

    model_config = ConfigDict(frozen=True)
    evidence_id: str
    role: _Role
    algorithm: str
    key_bits: int | None = Field(default=None, gt=0, exclude_if=lambda bits: bits is None)
    basis: _Basis
    status: _Status

    @property
    def role_label(self) -> str:
        """Keep user-facing wording independent from the wire identifier."""
        return _ROLE_LABELS[self.role]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def description(self) -> str:
        """Describe the algorithm without making a claim about a real forgery."""
        method = self.algorithm
        if self.key_bits and method.startswith("rsa-"):
            method = f"RSA-{self.key_bits} ({method})"
        subject = f"{self.role_label} · {method} · {self.basis}"
        if self.status == "classical":
            if self.basis in {"observed", "verified"}:
                return f"{subject}. Future quantum signature forgery risk."
            return f"{subject}. Future quantum signature forgery risk if used."
        if self.status == "post_quantum":
            return f"{subject}. Post-quantum signature algorithm."
        return f"{subject}. Quantum resistance is unknown."


def _method(
    row: Evidence,
    role: _Role,
    algorithm: str,
    basis: _Basis,
    *,
    status: _Status | None = None,
    key_bits: int | None = None,
) -> SignatureExposure:
    if status is None:
        profile = classify_signature_algorithm(algorithm)
        level = profile.nist_quantum_security_level if profile else None
        status = "unknown"
        if level is not None:
            status = "classical" if level == 0 else "post_quantum"
    return SignatureExposure(
        evidence_id=row.id,
        role=role,
        algorithm=algorithm,
        key_bits=key_bits,
        basis=basis,
        status=status,
    )


def _mail(row: Evidence) -> Iterator[SignatureExposure]:
    """A chain result alone cannot verify each historical ARC message signature."""
    sig = row.email
    if isinstance(sig, DKIMSignature):
        bits = sig.public_key.bits if sig.public_key else None
        basis: _Basis = "declared"
        if sig.verdict == "pass":
            local = row.source in {DNS_DKIM_SOURCE, OFFLINE_DKIM_SOURCE}
            basis = "verified" if local else "reported"
        yield _method(row, "dkim", sig.signature_algorithm, basis, key_bits=bits)
    if chain := observed_arc(row):
        for item in chain.signatures:
            if item.algorithm:
                role: _Role = "arc_seal" if item.role == "seal" else "arc_message"
                yield _method(row, role, item.algorithm, "declared", key_bits=item.key_bits)


def _observed(row: Evidence, *, indexer: bool) -> Iterator[SignatureExposure]:
    """Use the issuer algorithm, never the subject key's family or TLS group strength."""
    if row.evidence_type == "tls.cert.signature":
        if row.algorithm and row.algorithm != "UNKNOWN":
            role: _Role = "indexer_certificate_issuer" if indexer else "certificate_issuer"
            yield _method(row, role, row.algorithm, "observed", key_bits=row.key_bits)
    elif row.evidence_type == WALLET_SIGNATURE_EVIDENCE:
        if row.negotiated_group:
            yield _method(row, "wallet_signing_scheme", row.negotiated_group, "inferred")
    elif row.dns:
        for sig in row.dns.details:
            status: _Status = "unknown"
            if sig.algorithm in _DNS_CLASSICAL:
                status = "classical"
            elif sig.algorithm in {18, 19}:
                status = "post_quantum"
            yield _method(row, "dnssec_rrsig", sig.algorithm_name, "declared", status=status)


def _signatures(row: Evidence, *, indexer: bool) -> Iterator[SignatureExposure]:
    if row.failure_category:
        return
    if row.observation_type == ObservationType.OFFERED:
        if row.evidence_type == "ssh.hostkey" and row.algorithm:
            yield _method(row, "ssh_host_key", row.algorithm, "offered")
        return
    if row.observation_type == ObservationType.OBSERVED:
        yield from _observed(row, indexer=indexer)
    elif row.observation_type == ObservationType.NEGOTIATED:
        if row.evidence_type == "tls.negotiation" and row.handshake_signature:
            yield _method(row, "tls_handshake", row.handshake_signature, "observed")
    else:
        return
    yield from _mail(row)


def assess_signatures(evidence: Sequence[Evidence]) -> tuple[SignatureExposure, ...]:
    """Preserve independent sources, collapsing repeated methods only within one source."""
    wallets = {row.asset_id for row in evidence if row.evidence_type == WALLET_SIGNATURE_EVIDENCE}
    # An account and its indexer share one asset. Only the latter has an issuer.
    rows = scoped_observations(evidence) if any(row.email for row in evidence) else evidence
    methods = (item for row in rows for item in _signatures(row, indexer=row.asset_id in wallets))
    return tuple(dict.fromkeys(methods))


def _relevant(finding: Finding, exposure: SignatureExposure) -> bool:
    """A shared DNS answer or a TLS hop must not transfer one signature to other findings."""
    if exposure.role in {"arc_seal", "arc_message"}:
        return finding.finding_type.startswith("email.arc.")
    if exposure.role == "dkim":
        return finding.dkim is not None
    if exposure.role in {"certificate_issuer", "indexer_certificate_issuer"}:
        return finding.rule_id.startswith(("tls.cert.signature", "tls.cert.weak_signature"))
    return finding.primitive == "signature" or finding.rule_id.startswith("ssh.hostkey")


def explain_signatures(
    findings: list[Finding], exposures: tuple[SignatureExposure, ...]
) -> tuple[Finding, ...]:
    """Keep the explanation on the associated finding without affecting its stable ID."""
    by_id: dict[str, list[SignatureExposure]] = {}
    for item in exposures:
        if item.status == "classical":
            by_id.setdefault(item.evidence_id, []).append(item)
    result = []
    for finding in findings:
        additions = dict.fromkeys(
            item.description
            for ref in finding.evidence_ids
            for item in by_id.get(ref, ())
            if _relevant(finding, item) and item.description not in finding.description
        )
        if additions:
            detail = " ".join([finding.description, *additions])
            result.append(finding.model_copy(update={"description": detail}))
        else:
            result.append(finding)
    return tuple(result)


def distinct_methods(rows: tuple[SignatureExposure, ...]) -> tuple[SignatureExposure, ...]:
    """Collapse repeated observations only for display, retaining different proof and roles."""
    methods = {(row.role, row.algorithm, row.key_bits, row.basis, row.status): row for row in rows}
    priority = ("classical", "unknown", "post_quantum")
    return tuple(row for status in priority for row in methods.values() if row.status == status)


def signature_headline(methods: tuple[SignatureExposure, ...]) -> str:
    """Keep the same conclusion across brief and detailed reports."""
    if len(methods) == 1:
        return methods[0].description
    if any(row.status == "classical" for row in methods):
        return "Classical signatures carry a future quantum forgery risk."
    if any(row.status == "unknown" for row in methods):
        return "Quantum resistance is unknown for at least one signing method."
    return "All listed signature algorithms are post-quantum." if methods else ""


def _advice(action: str, methods: tuple[SignatureExposure, ...]) -> str:
    """Keep urgent recommendations first. A method offer cannot establish actual use."""
    if any(row.role in {"tls_handshake", "certificate_issuer"} for row in methods):
        return f"{action} Plan a signing upgrade to reduce future quantum forgery risk."
    if any(row.role == "ssh_host_key" for row in methods):
        return f"{action} Check which offered host keys clients use before planning migration."
    return action


def _with_risk(text: str, risk: str) -> str:
    """Let a dashboard read either the summary or the overall status independently."""
    return f"{text.rstrip('.')}. {risk}" if text else risk


def with_signature_risk(
    summary: ScanSummary, exposures: tuple[SignatureExposure, ...]
) -> ScanSummary:
    """Publish the same risk to scan consumers without changing transport or grading."""
    summary = summary.model_copy(update={"signature_exposure": exposures})
    interpretation = summary.interpretation
    methods = distinct_methods(
        tuple(
            item
            for item in exposures
            if item.status == "classical" and item.role != "indexer_certificate_issuer"
        )
    )
    if not interpretation or not methods:
        return summary
    display = interpretation.display
    evaluation = display.evaluation
    risk = signature_headline(methods)
    if risk in evaluation.summary:
        return summary
    evaluation = evaluation.model_copy(
        update={
            "summary": _with_risk(evaluation.summary, risk),
            "recommended_action": _advice(evaluation.recommended_action, methods),
        }
    )
    display = display.model_copy(
        update={
            "evaluation": evaluation,
            "overall_status": _with_risk(display.overall_status, risk),
            "future_quantum_risk": _with_risk(display.future_quantum_risk, risk),
        }
    )
    interpretation = interpretation.model_copy(
        update={
            "display": display,
            "recommended_action": _advice(interpretation.recommended_action, methods),
        }
    )
    return summary.model_copy(update={"interpretation": interpretation})
