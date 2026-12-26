# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved SMTP and policy records → one message context.

version + cipher → scoped TLS negotiation
other outcomes   → saved context only
route + contacts → independent policy and reporting evidence
outer MIME header → declared protection and optional deprecated digest
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    IPvAnyAddress,
    StrictBool,
    field_validator,
    model_validator,
)

from qureddy.core.email_arc import ARCObservation  # noqa: TC001 -- Pydantic field
from qureddy.core.email_destinations import report_address, tls_report_origin, tls_report_uri
from qureddy.core.target_models import MAX_PORT, MIN_PORT

# RFC 8461 §3.2 applies the same limit to policy text and recorded routes.
MAX_STS_AGE_SECONDS = 31_557_600

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Label = Annotated[str, Field(pattern=r"^[a-zA-Z0-9._-]{1,253}$")]


class MailRecord(BaseModel):
    """Reject unknown fields at every nesting level of a receipt."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


_RSA_MINIMUM = 1024
_RSA_RECOMMENDED = 2048
DKIMPolicy = Literal["prohibited", "below_recommendation", "no_conflict", "unknown"]


class SigningKey(MailRecord):
    """Identify the actual key even when a selector is reused."""

    owner: Label
    algorithm: Literal["RSA", "Ed25519"]
    bits: int = Field(strict=True, gt=0)
    spki_sha256: Digest


def key_policy(key: SigningKey | None) -> tuple[DKIMPolicy, tuple[str, ...]]:
    """RFC 8301 §3.2 sizes apply only to RSA. Ed25519 size is checked at import."""
    if key is None:
        return "unknown", ("No observed public key. Key size unknown.",)
    if key.algorithm == "RSA":
        if key.bits < _RSA_MINIMUM:
            return "prohibited", ("RFC 8301 §3.2 prohibits RSA below 1024 bits.",)
        if key.bits < _RSA_RECOMMENDED:
            return "below_recommendation", ("RFC 8301 §3.2 recommends at least 2048 RSA bits.",)
    return "no_conflict", ()


def signing_policy(method: str, key: SigningKey | None) -> tuple[DKIMPolicy, tuple[str, ...]]:
    """Explain the method independently of the signature verification result."""
    policy, reasons = key_policy(key)
    if method == "rsa-sha1":
        policy = "prohibited"
        reasons = ("RFC 8301 §3.1 prohibits RSA-SHA1.", *reasons)
    elif method == "ed25519-sha256":
        if key is None:
            reasons = ("RFC 8463 §3 defines Ed25519-SHA256.", *reasons)
        else:
            reasons = ("The 256-bit Ed25519 public key matches RFC 8463 §4.2.",)
    elif policy == "no_conflict":
        reasons = ("The RSA key meets the RFC 8301 §3.2 recommendation of at least 2048 bits.",)
    return policy, reasons


CertificateValidation = Literal["pass", "fail", "unchecked"]


class MailSession(MailRecord):
    """A saved connection. RFC 3207 §4 leaves delivery after a failed upgrade undecided."""

    utc: AwareDatetime
    client_ip: IPvAnyAddress
    receiver_ip: IPvAnyAddress
    public_sending_ip: None = None
    direction: Literal["send", "receive"] | None = None
    client_port: int | None = Field(default=None, strict=True, ge=MIN_PORT, le=MAX_PORT)
    receiver_port: int | None = Field(default=None, strict=True, ge=MIN_PORT, le=MAX_PORT)
    tls: Label | None = None
    cipher: Label | None = None
    group: Label | None = None
    # Saved negotiations already identify both parameters. Missing either alone
    # cannot establish encryption or plaintext without a producer's explicit outcome.
    outcome: Literal[
        "encrypted", "plaintext", "starttls_unavailable", "starttls_failed", "unknown"
    ] = Field(
        default_factory=lambda data: "encrypted" if data["tls"] and data["cipher"] else "unknown"
    )
    role: Literal["relay", "submission"] | None = None
    mode: Literal["starttls", "implicit"] | None = None
    receiver_host: Label | None = None
    certificate_validation: CertificateValidation | None = None
    certificate_validator: Label | None = None
    certificate_validated_at: AwareDatetime | None = None
    # RFC 3207 §4.2 resets SMTP extensions. An unqualified advertisement
    # cannot establish what the server offered after STARTTLS.
    starttls_advertised: StrictBool | None = None
    requiretls_advertised: StrictBool | None = None
    requiretls_phase: Literal["pre_tls", "post_tls"] | None = None
    requiretls_requested: StrictBool | None = None

    @field_validator("tls", "cipher", "group")
    @classmethod
    def _check_parameter(cls, value: str | None) -> str | None:
        """Require absent parameters to be omitted or null instead of synthetic asset names."""
        if value and value.lower() in {"-", "none", "null", "unknown", "plaintext", "unavailable"}:
            raise ValueError("expected a reported TLS parameter")
        return value

    @model_validator(mode="after")
    def _check_outcome(self) -> MailSession:
        permits_tls = self.outcome in {"encrypted", "unknown"}
        if not permits_tls and any((self.tls, self.cipher, self.group)):
            raise ValueError("TLS parameters contradict SMTP outcome")
        if self.outcome == "unknown" and all((self.tls, self.cipher)):
            raise ValueError("negotiated TLS parameters contradict unknown outcome")
        if self.mode == "implicit" and (not permits_tls or self.starttls_advertised is not None):
            raise ValueError("implicit TLS cannot describe plaintext or STARTTLS")
        return self

    @model_validator(mode="after")
    def _check_certificate(self) -> MailSession:
        """A failed TLS attempt can still have a recorded certificate result."""
        checked = self.certificate_validation in {"pass", "fail"}
        if checked and self.outcome in {"plaintext", "starttls_unavailable"}:
            raise ValueError("certificate check requires a TLS attempt")
        if not checked and any((self.certificate_validator, self.certificate_validated_at)):
            raise ValueError("certificate provenance requires a validation result")
        return self

    @model_validator(mode="after")
    def _check_requiretls_phase(self) -> MailSession:
        """RFC 8689 §§2, 4.2 rely on the subsequent EHLO. Never promote an earlier offer."""
        if self.requiretls_phase and self.requiretls_advertised is None:
            raise ValueError("REQUIRETLS phase requires an advertisement observation")
        if self.requiretls_phase == "pre_tls" and self.mode == "implicit":
            raise ValueError("implicit TLS has no pre-TLS EHLO")
        if self.requiretls_phase == "post_tls" and self.outcome not in {"encrypted", "unknown"}:
            raise ValueError("post-TLS EHLO contradicts SMTP outcome")
        return self

    @property
    def has_negotiation(self) -> bool:
        """Only complete parameters can enter the shared TLS inventory. Group is optional."""
        return self.outcome == "encrypted" and bool(self.tls and self.cipher)

    @property
    def outcome_label(self) -> str:
        """Give findings and Rich the same connection-scoped outcome."""
        if self.has_negotiation:
            return f"{self.tls} · {self.cipher}"
        return {
            "plaintext": "Plaintext",
            "starttls_unavailable": "STARTTLS unavailable",
            "starttls_failed": "STARTTLS failed",
            "encrypted": "Encrypted (incomplete TLS details)",
            "unknown": "Unknown transport security",
        }[self.outcome]


Disposition = Literal["none", "quarantine", "reject"]
type DMARCAlternatives = tuple[Disposition, Disposition]


class MailPolicy(MailRecord):
    """Records and explicitly attributed receiver results have separate semantics."""

    dmarc: Disposition | None = None
    adkim: Literal["s", "r"] | None = None
    aspf: Literal["s", "r"] | None = None
    spf: str | None = Field(default=None, pattern=r"^v=spf1( [ -~]*)?$", max_length=2048)
    observed_at: AwareDatetime | None = None
    policy_domain: Label | None = None
    organizational_domain: Label | None = None
    sp: Disposition | None = None
    np: Disposition | None = None
    psd: Literal["y", "n", "u"] | None = None
    t: Literal["y", "n"] | None = None
    authserv_id: Label | None = None
    receiver_dmarc: (
        Literal["none", "pass", "fail", "temperror", "permerror", "bestguesspass"] | None
    ) = None
    # Receiver assertions are distinct from verifier evidence and local delivery actions.
    receiver_dkim: Literal["none", "pass", "fail", "temperror", "permerror"] | None = None
    receiver_signer: Label | None = None
    receiver_compauth: Literal["pass", "fail", "none", "softpass"] | None = None
    receiver_compauth_reason: str | None = Field(default=None, pattern=r"^[0-9]{3}$")
    receiver_action: (
        Literal[
            "none",
            "reject",
            "quarantine",
            "oreject",
            "pct.quarantine",
            "pct.reject",
            "temperror",
            "permerror",
        ]
        | None
    ) = None
    receiver_spf: (
        Literal["none", "neutral", "pass", "fail", "softfail", "temperror", "permerror"] | None
    ) = None
    spf_domain: Label | None = None
    spf_identity: Literal["mailfrom", "helo"] | None = None
    receiver_disposition: Disposition | None = None

    def check_scope(self, domain: str, has_message: bool) -> None:
        """Require a related sender domain and bind receiver claims to the message."""
        # A leading dot binds both exact and parent matches to a DNS label boundary.
        for name in (self.policy_domain, self.organizational_domain):
            if name and not f".{domain}".endswith(f".{name.lower()}"):
                raise ValueError("unrelated sender policy domain")
        if self.authserv_id and not has_message:
            raise ValueError("receiver results require a message")

    @model_validator(mode="after")
    def _bind_receiver(self) -> MailPolicy:
        """RFC 9989 §5.3. Retain the provider and identity behind each recorded result."""
        has_result = any(
            (self.receiver_spf, self.receiver_dmarc, self.receiver_dkim, self.receiver_compauth)
        )
        if not any((has_result, self.dmarc, self.spf)):
            raise ValueError("empty policy evidence")
        if (has_result or self.receiver_disposition) and not all(
            (self.authserv_id, self.observed_at)
        ):
            raise ValueError("receiver evidence requires source and time")
        if self.receiver_spf and not all((self.spf_domain, self.spf_identity)):
            raise ValueError("receiver SPF requires its checked domain and identity")
        self._check_result_details()
        return self

    def _check_result_details(self) -> None:
        """A provider-specific detail must refer to its own method's verdict."""
        for detail, result, method in (
            (self.receiver_signer, self.receiver_dkim, "DKIM"),
            (self.receiver_action, self.receiver_dmarc, "DMARC"),
            (self.receiver_compauth_reason, self.receiver_compauth, "composite authentication"),
        ):
            if detail and not result:
                raise ValueError(f"receiver detail requires a {method} result")


class MailRoute(MailRecord):
    """Saved facts for one recipient domain and MX, without inferring enforcement."""

    observed_at: AwareDatetime
    recipient_domain: Label
    mx: Label
    sts_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9]{1,32}$")
    sts_mode: Literal["enforce", "testing", "none"] | None = None
    sts_max_age: int | None = Field(default=None, strict=True, ge=0, le=MAX_STS_AGE_SECONDS)
    sts_mx_match: StrictBool | None = None
    sts_fetch: Literal["validated", "failed", "expired", "unavailable"] | None = None
    dnssec: Literal["secure", "insecure", "bogus", "indeterminate"] | None = None
    tlsa: Literal["match", "mismatch", "missing", "unusable", "unavailable"] | None = None

    def check_scope(self, domain: str, receiver: str | None, has_message: bool) -> None:
        """Only a delivery can associate a sender with another domain's MX."""
        if receiver and self.mx.lower() != receiver.lower():
            raise ValueError("session and MX disagree")
        if self.recipient_domain.lower() != domain and not has_message:
            raise ValueError("unrelated mail route")

    @model_validator(mode="after")
    def _validate_route(self) -> MailRoute:
        """Keep an MTA-STS indicator separate from authenticated content and DNSSEC."""
        validated = self.sts_fetch in {"validated", "expired"}
        supplied = (self.sts_mode, self.sts_max_age, self.sts_mx_match)
        if not validated and any(value is not None for value in supplied):
            raise ValueError("MTA-STS content requires a recorded policy validation")
        # Zero is a legitimate policy lifetime.
        if validated and None in (self.sts_mode, self.sts_max_age):
            raise ValueError("MTA-STS policy requires mode and lifetime")
        if self.tlsa in {"match", "mismatch"} and self.dnssec != "secure":
            raise ValueError("DANE validation requires secure DNSSEC evidence")
        return self


ReportAddress = Annotated[str, Field(max_length=320), AfterValidator(report_address)]
_ReportOrigin = Annotated[str, Field(max_length=2048), AfterValidator(tls_report_origin)]
_TLSReportURI = Annotated[ReportAddress | _ReportOrigin, BeforeValidator(tls_report_uri)]


class ReportDestinations(MailRecord):
    """Published destinations do not establish administrator identity."""

    administrator: None
    dmarc_reports: tuple[ReportAddress, ...]
    tls_reports: tuple[_TLSReportURI, ...]

    @field_validator("tls_reports")
    @classmethod
    def _unique_destinations(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Multiple report paths may reduce to the same public origin."""
        return tuple(dict.fromkeys(values))


type DKIMExamination = Literal["unexamined", "unsigned", "signed"]


type ContentProtection = Literal[
    "smime_signed", "smime_encrypted", "smime_opaque", "openpgp_signed", "openpgp_encrypted"
]
type DeclaredMIMEDigest = Literal["MD5", "SHA-1"]
type ReceivedProtocol = Literal["tls_claim", "unmarked", "other"]
type MessageFormatIssue = Literal[
    "binary_body", "long_header", "missing_from", "invalid_from", "nul_header", "malformed_dkim"
]
MAX_TRACE_HEADERS = 100


class DeliveryContext(MailRecord):
    """Keep examination distinct from a signature verdict, even on a shared SMTP hop."""

    run_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    source: Literal["microsoft365", "exchange-online", "exchange-server"] | None = None
    author_domain: Label | None = None
    message_sha256: Digest | None = None
    transport: MailSession | None = None
    policy: MailPolicy | None = None
    contacts: ReportDestinations | None = None
    route: MailRoute | None = None
    dkim_examination: DKIMExamination
    received_protocols: tuple[ReceivedProtocol, ...] = Field(
        default=(), max_length=MAX_TRACE_HEADERS, exclude_if=lambda values: not values
    )
    format_issues: tuple[MessageFormatIssue, ...] = Field(
        default=(), max_length=6, exclude_if=lambda values: not values
    )
    arc: ARCObservation | None = Field(default=None, exclude_if=lambda value: value is None)
    content_protection: ContentProtection | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    declared_mime_digest: DeclaredMIMEDigest | None = Field(
        default=None, exclude_if=lambda value: value is None
    )

    @field_validator("format_issues")
    @classmethod
    def _unique_issues(
        cls, issues: tuple[MessageFormatIssue, ...]
    ) -> tuple[MessageFormatIssue, ...]:
        """One finding per condition, even when several headers share it."""
        if len(issues) != len(set(issues)):
            raise ValueError("duplicate message format issue")
        return issues

    @model_validator(mode="after")
    def _bind_mime_digest(self) -> DeliveryContext:
        """Keep the digest under the same original-message restriction as its protocol."""
        if self.declared_mime_digest and self.content_protection not in {
            "smime_signed",
            "openpgp_signed",
        }:
            raise ValueError("MIME digest requires a signed declaration")
        return self

    @property
    def unbound_message(self) -> bool:
        """Unusable original headers cannot supply an identity or transport claim."""
        return bool({"missing_from", "invalid_from", "nul_header"}.intersection(self.format_issues))

    def _check_requiretls_request(self, has_message: bool) -> None:
        """RFC 8689 §4.2 binds the sender's TLS requirement to a specific message."""
        if self.transport and self.transport.requiretls_requested is not None and not has_message:
            raise ValueError("REQUIRETLS request status requires a message")

    def _bind_policy(self, domain: str, has_message: bool) -> None:
        """A saved policy and a recipient route must apply to this delivery."""
        self._check_requiretls_request(has_message)
        if self.policy:
            self.policy.check_scope(domain, has_message)
        if self.route:
            receiver = self.transport.receiver_host if self.transport else None
            self.route.check_scope(domain, receiver, has_message)
