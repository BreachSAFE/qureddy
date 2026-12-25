# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Domain models for QuReddy.

The field set is part of the 0.2 JSON compatibility contract; changes require
an accompanying schema and compatibility review.

    evidence ──▶ Finding ──▶ JSON / JSONL / Rich / CBOM
                    │
                    └─▶ cwe_ids derived from the shared rule mapping
"""

from __future__ import annotations

import ipaddress
import operator
import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator, model_validator

from qureddy import __version__ as _version
from qureddy.core.certificate import CertificateDetails, CertificateObservation  # noqa: TC001
from qureddy.core.coverage import CoverageReceipt  # noqa: TC001
from qureddy.core.cwe import cwe_ids_for_rule
from qureddy.core.email import (  # noqa: TC001 -- Pydantic runtime fields
    DKIMAssessment,
    DKIMSignature,
    PostmasterReport,
)
from qureddy.core.email_policy import DeliveryContext  # noqa: TC001
from qureddy.core.evaluation import InterpretationDisplay, PostureEvaluation  # noqa: F401
from qureddy.core.evaluation import PostureAxes as PostureAxes  # noqa: PLC0414
from qureddy.core.evaluation import ScanInterpretation as ScanInterpretation  # noqa: PLC0414, TC001
from qureddy.core.nist_levels import NistLevels  # noqa: TC001
from qureddy.core.probe_models import ExternalToolDependency as ExternalToolDependency  # noqa: PLC0414
from qureddy.core.probe_models import OpenSSLDependency as OpenSSLDependency  # noqa: PLC0414
from qureddy.core.probe_models import ProbeCommand as ProbeCommand  # noqa: PLC0414
from qureddy.core.probe_models import ProbeResult as ProbeResult  # noqa: TC001, PLC0414
from qureddy.core.probe_models import RuntimeDependency as RuntimeDependency  # noqa: TC001, PLC0414
from qureddy.core.quscore import QuScoreResult  # noqa: TC001
from qureddy.core.registry_identifiers import RegistryIdentifier  # noqa: TC001
from qureddy.core.ssh_score import SSHScore  # noqa: TC001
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

MIN_PORT = 1
MAX_PORT = 65535

# Canonical hostname grammar lives here because targets.py imports ScanTarget
# from this module; the reverse import would be circular. targets.py imports
# HOSTNAME_PATTERN from here, so there is exactly one copy (#315).
# Callers use `.fullmatch` (not `.match`): the trailing `$` also matches just
# before a final "\n", so `.match` would accept "example.com\n" and let a
# control char / newline reach OpenSSL argv; `.fullmatch` rejects it (#369).
HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$",
)

# Constrain schemes so deserialized input cannot reach downstream tooling (#369).
# "btc" and "eth" name a wallet scan: the endpoint contacted is a chain indexer or
# RPC node, and the account under examination travels in ScanTarget.subject.
SUPPORTED_SCHEMES = frozenset({"tls", "ssh", "ike", "btc", "eth", "ltc", "cert"})

# Schemes whose subject is an account identifier rather than the endpoint itself.
SUBJECT_SCHEMES = frozenset({"btc", "eth", "ltc"})


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _optional_metadata_field(*, ge: int | None = None) -> Any:
    if ge is None:
        return Field(default=None, exclude_if=lambda value: value is None)
    return Field(default=None, ge=ge, exclude_if=lambda value: value is None)


class ScanTarget(BaseModel):
    """A normalized scan target.

    Issue #236: enforces its own invariants at the construction boundary
    so a caller building this model directly (or deserializing external
    JSON via `model_validate`) cannot supply a `locator` that names a
    different endpoint than `host`/`port`/`sni` — the scanner would
    connect to the latter but attribute evidence to the former.
    """

    model_config = FROZEN

    original_input: str
    host: str
    port: int = Field(ge=MIN_PORT, le=MAX_PORT)
    sni: str | None
    scheme: str = "tls"
    starttls_mode: StartTLSMode | None = Field(default=None, exclude_if=lambda value: value is None)
    # A wallet scan asks an indexer about an account, so the endpoint in
    # host/port/locator and the thing examined are different identifiers. subject
    # carries the account; locator keeps naming the endpoint actually contacted,
    # which is what every existing consumer of locator already assumes.
    subject: str | None = Field(default=None, exclude_if=lambda value: value is None)
    locator: str

    def transport_fields(self) -> dict[str, str]:
        """Project TLS transport from the measured target, independently of port."""
        if self.scheme != "tls":
            return {}
        if self.starttls_mode is None:
            return {"transport_mode": "direct"}
        return {
            "transport_mode": self.starttls_mode.value,
            "starttls_mode": self.starttls_mode.value,
        }

    @field_validator("host")
    @classmethod
    def _host_must_be_valid(cls, value: str) -> str:
        if not value or not value.strip():
            msg = "host cannot be empty"
            raise ValueError(msg)
        if "[" in value or "]" in value:
            # scanners/tls/_net.py::build_connect_target brackets IPv6
            # hosts itself and assumes `host` is stored unbracketed
            # (confirmed live: a pre-bracketed host produces a
            # double-bracketed, malformed `-connect` argv). Reject at
            # the source instead of letting that corruption happen
            # downstream in a different module.
            msg = f"host must not contain brackets, store IPv6 unbracketed: {value!r}"
            raise ValueError(msg)
        if not _is_ip_literal(value) and not HOSTNAME_PATTERN.fullmatch(value):
            msg = f"host is not a valid hostname or IP: {value!r}"
            raise ValueError(msg)
        return value

    @field_validator("sni")
    @classmethod
    def _sni_must_be_valid(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.strip():
            msg = "sni cannot be empty or whitespace-only"
            raise ValueError(msg)
        if not HOSTNAME_PATTERN.fullmatch(value):
            # SNI is passed verbatim as OpenSSL's `-servername`; a leading dash,
            # newline, control char, ANSI escape, or space is argv injection or
            # a non-hostname that has no business on the wire (RFC 6066, #369/#145).
            msg = f"sni is not a valid hostname: {value!r}"
            raise ValueError(msg)
        return value

    @field_validator("scheme")
    @classmethod
    def _scheme_must_be_supported(cls, value: str) -> str:
        if value not in SUPPORTED_SCHEMES:
            msg = f"scheme must be one of {sorted(SUPPORTED_SCHEMES)}: {value!r}"
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _locator_matches_endpoint(self) -> ScanTarget:
        if self.scheme == "cert" and self.locator != f"cert://{self.original_input}":
            raise ValueError(f"locator {self.locator!r} does not match certificate path")
        if self.scheme == "cert":
            return self
        rendered_host = f"[{self.host}]" if ":" in self.host else self.host
        expected = f"{self.scheme}://{rendered_host}:{self.port}"
        if self.locator != expected:
            msg = f"locator {self.locator!r} does not match host/port/scheme {expected!r}"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _subject_belongs_to_a_subject_scheme(self) -> ScanTarget:
        # A subject on a tls/ssh/ike target would be silently ignored by every
        # renderer, so reject it at construction instead of carrying dead data.
        if self.subject is not None and self.scheme not in SUBJECT_SCHEMES:
            msg = f"subject is only valid for {sorted(SUBJECT_SCHEMES)}: scheme is {self.scheme!r}"
            raise ValueError(msg)
        if self.subject is not None and not self.subject.strip():
            msg = "subject cannot be empty or whitespace-only"
            raise ValueError(msg)
        return self


class EmailDomainTarget(BaseModel):
    """Email domain → portless inventory asset, never a connectable endpoint."""

    model_config = FROZEN

    host: str
    original_input: str
    locator: str
    scheme: Literal["email"] = "email"
    port: None = None
    sni: None = None
    subject: None = None
    starttls_mode: None = None

    @model_validator(mode="after")
    def _validate_domain(self) -> EmailDomainTarget:
        if (
            not HOSTNAME_PATTERN.fullmatch(self.host)
            or _is_ip_literal(self.host)
            or self.host != self.original_input.lower().removesuffix(".")
            or self.locator != f"email://{self.host}"
        ):
            raise ValueError("invalid mail domain or locator")
        return self

    def transport_fields(self) -> dict[str, str]:
        """A domain has no transport. A supplied SMTP receipt has its own scope."""
        return {}


ReportTarget = ScanTarget | EmailDomainTarget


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
    #: A public key this scanner read, hex encoded. Public by definition and, for
    #: a chain account, already published on a public ledger, so it travels as
    #: evidence. A private key or any secret never lands here.
    public_key: str | None = None
    #: Encoding of `public_key`, e.g. SEC1-compressed, so a reader knows how to
    #: parse the bytes rather than guessing from their length.
    public_key_format: str | None = None
    server_software: str | None = None
    server_version: str | None = None
    probe_role: ProbeRole | None = None
    expected_group: str | None = None
    ike_exchange_mode: IkeExchangeMode | None = Field(
        default=None, exclude_if=lambda value: value is None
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
    email: DKIMSignature | DeliveryContext | PostmasterReport | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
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
    dkim: DKIMAssessment | None = Field(default=None, exclude_if=lambda value: value is None)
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
    ike_exchange_mode: IkeExchangeMode | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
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

    @model_validator(mode="before")
    @classmethod
    def _derive_cwe_ids(cls, values: dict[str, object]) -> dict[str, object]:
        """Derive the persisted CWE projection from the canonical rule ID."""
        normalized = values.copy()
        normalized["cwe_ids"] = cwe_ids_for_rule(str(normalized.get("rule_id", "")))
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
    provenance: ScanProvenance | None = Field(default=None, exclude_if=lambda value: value is None)


class ScanSummary(BaseModel):
    """Top-line summary of a scan result.

    ``nist_quantum_security_levels`` is a compact capability rollup, not the
    richer readiness verdict. It contains every distinct NIST/CycloneDX level
    established among recognized KEX or signature observations; ``0`` means
    CycloneDX “none of the NIST categories are met”, while ``None`` means no
    classified level was established or observed.
    """

    model_config = FROZEN

    target: str
    finding_count: int
    highest_severity: Severity | None = None
    readiness: Readiness
    transport_mode: str | None = Field(default=None, exclude_if=lambda value: value is None)
    starttls_mode: str | None = Field(default=None, exclude_if=lambda value: value is None)
    nist_levels: NistLevels | None = Field(default=None, exclude_if=lambda value: value is None)
    nist_quantum_security_levels: tuple[int, ...] | None = None
    nist_quantum_security_level_max: int | None = Field(default=None, ge=0, le=5)
    failure_category: FailureCategory | None = None
    interpretation: ScanInterpretation | None = _optional_metadata_field()
    quscore: SSHScore | QuScoreResult | None = _optional_metadata_field()
    quscore_reason: str | None = _optional_metadata_field()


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
