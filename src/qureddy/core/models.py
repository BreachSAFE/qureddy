# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Domain models for QuReddy.

Evidence + rule verdicts + mapped CWE IDs → Finding → canonical identity and exports
"""

from __future__ import annotations

import operator
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from qureddy import __version__ as _version
from qureddy.core import email_policy  # noqa: TC001 -- typed verdicts for Pydantic
from qureddy.core.certificate import CertificateDetails, CertificateObservation  # noqa: TC001
from qureddy.core.certificate_score import CertificateScore
from qureddy.core.coverage import CoverageReceipt  # noqa: TC001
from qureddy.core.cwe import cvss_for_cwe, cwe_ids_for_rule
from qureddy.core.rules import description_for_rule
from qureddy.core.dns import DNSObservation  # noqa: TC001 -- runtime field
from qureddy.core.dns_score import DNSScore
from qureddy.core.email import DKIMAssessment, EmailObservation  # noqa: TC001 -- runtime fields
from qureddy.core.email_compliance import PostmasterAssessment  # noqa: TC001 -- runtime field
from qureddy.core.email_policy_score import policy_anchor
from qureddy.core.email_scope import dkim_by_evidence
from qureddy.core.email_score import EmailScore, finding_score
from qureddy.core.evaluation import InterpretationDisplay, PostureEvaluation  # noqa: F401
from qureddy.core.evaluation import PostureAxes as PostureAxes  # noqa: PLC0414
from qureddy.core.evaluation import ScanInterpretation as ScanInterpretation  # noqa: PLC0414, TC001
from qureddy.core.nist_levels import NistLevels  # noqa: TC001
from qureddy.core.probe_models import ExternalToolDependency as ExternalToolDependency  # noqa: PLC0414
from qureddy.core.probe_models import OpenSSLDependency as OpenSSLDependency  # noqa: PLC0414
from qureddy.core.probe_models import ProbeCommand as ProbeCommand  # noqa: PLC0414
from qureddy.core.probe_models import ProbeResult as ProbeResult  # noqa: TC001, PLC0414
from qureddy.core.probe_models import RuntimeDependency as RuntimeDependency  # noqa: TC001, PLC0414
from qureddy.core.quscore import QUSCORE_MAX, QUSCORE_MIN, QuScoreResult
from qureddy.core.registry_identifiers import RegistryIdentifier  # noqa: TC001
from qureddy.core.score_policy import validate_assessment
from qureddy.core.signature_exposure import SignatureExposure, assess_signatures
from qureddy.core.ssh_score import SSHScore
from qureddy.core.target_models import (
    HOSTNAME_PATTERN as HOSTNAME_PATTERN,  # noqa: PLC0414 -- public API
)
from qureddy.core.target_models import MAX_PORT as MAX_PORT  # noqa: PLC0414 -- public API
from qureddy.core.target_models import MIN_PORT as MIN_PORT  # noqa: PLC0414 -- public API
from qureddy.core.target_models import (
    SUBJECT_SCHEMES as SUBJECT_SCHEMES,  # noqa: PLC0414 -- public API
)
from qureddy.core.target_models import (
    SUPPORTED_SCHEMES as SUPPORTED_SCHEMES,  # noqa: PLC0414 -- public API
)
from qureddy.core.target_models import (
    EmailDomainTarget as EmailDomainTarget,  # noqa: PLC0414 -- public API
)
from qureddy.core.target_models import (
    ReportTarget as ReportTarget,  # noqa: PLC0414, TC001 -- public API
)
from qureddy.core.target_models import ScanTarget as ScanTarget  # noqa: PLC0414 -- public API
from qureddy.core.vocabulary import (
    LOCAL_CAPABILITY_CATEGORIES as LOCAL_CAPABILITY_CATEGORIES,  # noqa: PLC0414
)
from qureddy.core.vocabulary import AxisStatus as AxisStatus  # noqa: PLC0414
from qureddy.core.vocabulary import Confidence as Confidence  # noqa: PLC0414
from qureddy.core.vocabulary import (
    CryptoClassificationStatus as CryptoClassificationStatus,  # noqa: PLC0414
)
from qureddy.core.vocabulary import FailureCategory as FailureCategory  # noqa: PLC0414
from qureddy.core.vocabulary import HndlExposure as HndlExposure  # noqa: PLC0414
from qureddy.core.vocabulary import HygieneStatus as HygieneStatus  # noqa: PLC0414
from qureddy.core.vocabulary import IkeExchangeMode as IkeExchangeMode  # noqa: PLC0414
from qureddy.core.vocabulary import IkeProbeState as IkeProbeState  # noqa: PLC0414
from qureddy.core.vocabulary import IkeTransport as IkeTransport  # noqa: PLC0414
from qureddy.core.vocabulary import ObservationType as ObservationType  # noqa: PLC0414
from qureddy.core.vocabulary import OutputFormat as OutputFormat  # noqa: PLC0414
from qureddy.core.vocabulary import PqcSupport as PqcSupport  # noqa: PLC0414
from qureddy.core.vocabulary import ProbeRole as ProbeRole  # noqa: PLC0414
from qureddy.core.vocabulary import Readiness as Readiness  # noqa: PLC0414
from qureddy.core.vocabulary import Severity as Severity  # noqa: PLC0414
from qureddy.core.vocabulary import StartTLSMode as StartTLSMode  # noqa: PLC0414

FROZEN = ConfigDict(frozen=True, extra="forbid")


def _optional_metadata_field(*, ge: int | None = None) -> Any:
    if ge is None:
        return Field(default=None, exclude_if=lambda value: value is None)
    return Field(default=None, ge=ge, exclude_if=lambda value: value is None)


class Asset(BaseModel):
    """A scanned crypto asset (e.g., a TLS endpoint)."""

    model_config = FROZEN

    id: str
    identity_hash: str | None = Field(default=None, exclude_if=lambda value: value is None)
    asset_type: str
    locator: str
    display_name: str
    protocol: str = "tls"
    protocol_version: str | None = None
    algorithm: str | None = None
    primitive: str | None = None
    parameter_set_identifier: str | None = None
    key_size: int | None = None
    negotiated_group: str | None = None
    bom_ref: str | None = None
    oid: str | None = None
    nist_quantum_security_level: int | None = Field(default=None, ge=0, le=5)
    protocol_identifiers: tuple[RegistryIdentifier, ...] = Field(
        default_factory=tuple, exclude_if=operator.not_
    )


class Evidence(BaseModel):
    """Observation supporting a finding, including optional typed protocol details."""

    model_config = FROZEN

    id: str
    identity_hash: str | None = Field(default=None, exclude_if=lambda value: value is None)
    asset_id: str
    evidence_type: str
    observation_type: ObservationType
    source: str
    runtime: str | None = None
    protocol: str = "tls"
    protocol_version: str | None = None
    cipher_suite: str | None = None
    algorithm: str | None = None
    primitive: str | None = None
    oid: str | None = None
    parameter_set_identifier: str | None = None
    nist_quantum_security_level: int | None = Field(default=None, ge=0, le=5)
    classical_security_level: int | None = _optional_metadata_field(ge=0)
    classification_status: CryptoClassificationStatus | None = _optional_metadata_field()
    negotiated_group: str | None = None
    handshake_signature: str | None = None
    handshake_hash: str | None = None
    key_bits: int | None = Field(default=None, ge=1)
    #: Hex-encoded public key observed by this scanner. Never include private keys.
    public_key: str | None = None
    #: Encoding of `public_key`, e.g. SEC1-compressed, so a reader knows how to
    #: parse the bytes rather than guessing from their length.
    public_key_format: str | None = None
    server_software: str | None = None
    server_version: str | None = None
    probe_role: ProbeRole | None = None
    expected_group: str | None = None
    ike_exchange_mode: IkeExchangeMode | None = _optional_metadata_field()
    transport: IkeTransport | None = Field(default=None, exclude_if=lambda value: value is None)
    probe_state: IkeProbeState | None = Field(default=None, exclude_if=lambda value: value is None)
    attempt_number: int | None = Field(default=None, ge=1, exclude_if=lambda value: value is None)
    return_code: int | None = Field(default=None, exclude_if=lambda value: value is None)
    duration_ms: int | None = Field(default=None, ge=0, exclude_if=lambda value: value is None)
    probe_identity: str | None = Field(default=None, exclude_if=lambda value: value is None)
    protocol_identifiers: tuple[RegistryIdentifier, ...] = Field(
        default_factory=tuple, exclude_if=operator.not_
    )
    ike_group_id: int | None = Field(
        default=None,
        ge=0,
        le=65535,
        exclude_if=lambda value: value is None,
    )
    probe_result: ProbeResult | None = None
    failure_category: FailureCategory | None = None
    confidence: Confidence = Confidence.HIGH
    notes: tuple[str, ...] = Field(default_factory=tuple)
    dns: DNSObservation | None = _optional_metadata_field()
    email: EmailObservation | None = Field(default=None, exclude_if=lambda value: value is None)
    certificate_record: CertificateObservation | None = Field(
        default=None, exclude=True, repr=False
    )
    certificate_pem: str | None = Field(default=None, exclude=True, repr=False)

    @computed_field(exclude_if=lambda value: value is None)  # type: ignore[prop-decorator]
    @property
    def certificate(self) -> CertificateDetails | None:
        """Return the stable public projection of an internal certificate observation."""
        observed = self.certificate_record
        return observed.public_details() if observed is not None else None


class Finding(BaseModel):
    """Classification produced by policy evaluation."""

    model_config = FROZEN

    id: str
    finding_hash: str | None = Field(default=None, exclude_if=lambda value: value is None)
    dkim: DKIMAssessment | None = _optional_metadata_field()
    postmaster: PostmasterAssessment | None = _optional_metadata_field()
    dmarc_request: email_policy.Disposition | None = _optional_metadata_field()
    dmarc_alternatives: email_policy.DMARCAlternatives | None = _optional_metadata_field()
    certificate_validation: email_policy.CertificateValidation | None = _optional_metadata_field()
    asset_id: str
    evidence_ids: tuple[str, ...] = Field(min_length=1)
    rule_id: str
    finding_type: str
    title: str
    description: str
    severity: Severity
    readiness: Readiness
    confidence: Confidence
    runtime: str | None = None
    algorithm: str | None = None
    primitive: str | None = None
    parameter_set_identifier: str | None = None
    key_size: int | None = None
    protocol: str = "tls"
    protocol_version: str | None = None
    negotiated_group: str | None = None
    bom_ref: str | None = None
    oid: str | None = None
    nist_quantum_security_level: int | None = Field(default=None, ge=0, le=5)
    classical_security_level: int | None = _optional_metadata_field(ge=0)
    classification_status: CryptoClassificationStatus | None = _optional_metadata_field()
    ike_exchange_mode: IkeExchangeMode | None = _optional_metadata_field()
    ike_exchange_modes: tuple[IkeExchangeMode, ...] = Field(
        default_factory=tuple, exclude_if=operator.not_
    )
    transport: IkeTransport | None = Field(default=None, exclude_if=lambda value: value is None)
    probe_state: IkeProbeState | None = Field(default=None, exclude_if=lambda value: value is None)
    attempt_number: int | None = Field(default=None, ge=1, exclude_if=lambda value: value is None)
    return_code: int | None = Field(default=None, exclude_if=lambda value: value is None)
    duration_ms: int | None = Field(default=None, ge=0, exclude_if=lambda value: value is None)
    probe_identity: str | None = Field(default=None, exclude_if=lambda value: value is None)
    protocol_identifiers: tuple[RegistryIdentifier, ...] = Field(
        default_factory=tuple, exclude_if=operator.not_
    )

    cwe_ids: tuple[str, ...] = Field(default_factory=tuple, exclude_if=operator.not_)
    references: tuple[str, ...] = Field(default_factory=tuple, exclude_if=operator.not_)
    remediation: str | None = Field(default=None, exclude_if=lambda v: v is None)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_metrics: str | None = None

    def primary_evidence(self, sources: dict[str, Evidence]) -> Evidence | None:
        """Use the policy source when available, preserving the full ordered reference list."""
        row = policy_anchor(self, sources) or sources.get(self.evidence_ids[0])
        return row if row and row.asset_id == self.asset_id else None

    @model_validator(mode="before")
    @classmethod
    def _derive_cwe_and_cvss(cls, values: dict[str, object]) -> dict[str, object]:
        """Derive CWE IDs, CVSS, and synthesized description from the canonical rule ID."""
        normalized = values.copy()
        rule_id = str(normalized.get("rule_id", ""))
        cwe_ids = cwe_ids_for_rule(rule_id)
        normalized["cwe_ids"] = cwe_ids
        # Hydrate CVSS from the first CWE if not already set
        if normalized.get("cvss_score") is None and cwe_ids:
            cvss = cvss_for_cwe(cwe_ids[0])
            if cvss is not None:
                normalized["cvss_score"] = cvss[0]
                normalized["cvss_metrics"] = cvss[1]
        # Synthesize description: observation + registry description
        if normalized.get("description"):
            registry_desc = description_for_rule(rule_id)
            normalized["description"] = f"{normalized['description']} {registry_desc}"
        return normalized


class ScanProvenance(BaseModel):
    """Advisory build identity; absent context remains explicitly null."""

    model_config = FROZEN

    distribution: str
    source_revision: str | None = None
    source_dirty: bool | None = None
    container_digest: str | None = None


class ScanMetadata(BaseModel):
    """Run-level metadata. Built once at end-of-scan."""

    model_config = FROZEN

    scan_id: str
    started_at: datetime
    completed_at: datetime
    scanner_name: str = "tls"
    scanner_version: str = _version
    status: str
    transport_mode: str | None = Field(default=None, exclude_if=lambda value: value is None)
    starttls_mode: str | None = Field(default=None, exclude_if=lambda value: value is None)
    total_attempts: int = 1
    duration_ms: int | None = _optional_metadata_field(ge=0)
    provenance: ScanProvenance | None = Field(default=None, exclude_if=lambda value: value is None)


type ScanScore = SSHScore | QuScoreResult | EmailScore | CertificateScore | DNSScore


class ScanSummary(BaseModel):
    """Top-line summary of a scan result.

    The inventory records distinct KEX and signature levels. Zero means no
    NIST category is met. None means there was no classified observation.
    """

    model_config = FROZEN

    target: str
    finding_count: int
    truncated: bool | None = _optional_metadata_field()
    highest_severity: Severity | None = None
    readiness: Readiness
    transport_mode: str | None = Field(default=None, exclude_if=lambda value: value is None)
    starttls_mode: str | None = Field(default=None, exclude_if=lambda value: value is None)
    nist_levels: NistLevels | None = Field(default=None, exclude_if=lambda value: value is None)
    nist_quantum_security_levels: tuple[int, ...] | None = None
    nist_quantum_security_level_max: int | None = Field(default=None, ge=0, le=5)
    failure_category: FailureCategory | None = None
    interpretation: ScanInterpretation | None = _optional_metadata_field()
    signature_exposure: tuple[SignatureExposure, ...] = Field(default=(), exclude_if=operator.not_)
    quscore: ScanScore | None = _optional_metadata_field()
    policy_score: EmailScore | None = _optional_metadata_field()
    delivery_scores: dict[str, EmailScore] = Field(default_factory=dict, exclude_if=operator.not_)
    quscore_reason: str | None = _optional_metadata_field()

    def quscore_metadata(self) -> dict[str, str | int]:
        """Project one assessment for flat exports without inferring scope from the target."""
        fields: dict[str, str | int] = {}
        if self.quscore_reason:
            fields.update(quscore_reason=self.quscore_reason, quscore_status="insufficient")
        score = self.quscore
        if score is not None and score.score is not None:
            status = "limited" if self.quscore_reason else "assessed"
            if score.rating is not None:
                fields["quscore_rating"] = score.rating.value
            fields.update(
                quscore=score.score,
                quscore_method=score.method,
                quscore_scope=score.scope,
                quscore_status=status,
                quscore_direction="higher_is_better",
                quscore_min=QUSCORE_MIN,
                quscore_max=QUSCORE_MAX,
            )
        if isinstance(score, EmailScore | CertificateScore | DNSScore):
            fields.update(score.metadata())
        return fields


class ScanResult(BaseModel):
    """Top-level scan output. Field order is the JSON schema contract."""

    model_config = FROZEN

    schema_version: str = "qureddy.scan.v1"
    scan: ScanMetadata
    target: ReportTarget
    dependencies: tuple[RuntimeDependency, ...]
    coverage: tuple[CoverageReceipt, ...] = Field(default_factory=tuple, exclude_if=operator.not_)
    assets: tuple[Asset, ...]
    evidence: tuple[Evidence, ...]
    findings: tuple[Finding, ...]
    summary: ScanSummary

    @model_validator(mode="after")
    def _validate_assessment(self) -> ScanResult:
        """Reject replayed grades that moved, duplicated or changed a contribution."""
        validate_assessment(self)
        if self.summary.signature_exposure and self.summary.signature_exposure != assess_signatures(
            self.evidence
        ):
            raise ValueError("signature exposure differs from the linked evidence")
        return self

    def publisher_assessment(self) -> EmailScore | None:
        """A saved route may also have policy scope. Only DNS can supply a publisher grade."""
        if self.summary.policy_score is not None:
            return self.summary.policy_score
        score = self.summary.quscore
        if isinstance(score, EmailScore) and score.scope == "policy":
            return score if any(item.dns for item in self.evidence) else None
        return None

    def quscore_for(self, finding: Finding) -> ScanScore | None:
        """Use the relevant delivery for each finding, independent of report order."""
        if isinstance(self.summary.quscore, EmailScore):
            # A resolver failure is independent of policy controls using the same question.
            if finding.protocol == "dns":
                return None
            return finding_score(self, finding)
        return self.summary.quscore

    def quscore_metadata_for(self, finding: Finding) -> dict[str, str | int]:
        """Keep flat export fields consistent with the canonical score for this subject."""
        score = self.quscore_for(finding)
        if score is self.summary.quscore:
            return self.summary.quscore_metadata()
        reason = (
            score.limitation_for(self.publisher_assessment())
            if isinstance(score, EmailScore)
            else None
        )
        scoped = self.summary.model_copy(update={"quscore": score, "quscore_reason": reason})
        return scoped.quscore_metadata()

    def dkim_by_evidence(self) -> dict[str, DKIMAssessment]:
        """Index each assessment by its canonical signature evidence reference."""
        return dkim_by_evidence(self.findings, self.evidence)
