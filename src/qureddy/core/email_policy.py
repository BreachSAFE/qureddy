# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved SMTP and policy records → one message context.

version + cipher → scoped TLS negotiation
other outcomes   → saved context only
route + contacts → independent policy and reporting evidence
"""

from __future__ import annotations

import re
from email.errors import MessageError
from email.headerregistry import Address
from typing import Annotated, Literal
from urllib.parse import unquote, urlsplit

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    HttpUrl,
    IPvAnyAddress,
    StrictBool,
    field_validator,
    model_validator,
)

from qureddy.core.target_models import HOSTNAME_PATTERN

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


def signing_policy(method: str, key: SigningKey | None) -> tuple[DKIMPolicy, tuple[str, ...]]:
    """Explain the method independently of the signature verification result."""
    policy, reasons = _key_policy(key)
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


class MailSession(MailRecord):
    """A saved connection. RFC 3207 §4 leaves delivery after a failed upgrade undecided."""

    utc: AwareDatetime
    client_ip: IPvAnyAddress
    receiver_ip: IPvAnyAddress
    public_sending_ip: None = None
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
    certificate_validation: Literal["pass", "fail", "unchecked"] | None = None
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
    receiver_dmarc: Literal["none", "pass", "fail", "temperror", "permerror"] | None = None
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
        if not any((self.dmarc, self.spf, self.receiver_spf, self.receiver_dmarc)):
            raise ValueError("empty policy evidence")
        has_result = any((self.receiver_spf, self.receiver_dmarc, self.receiver_disposition))
        if has_result and not all((self.authserv_id, self.observed_at)):
            raise ValueError("receiver evidence requires source and time")
        if self.receiver_spf and not all((self.spf_domain, self.spf_identity)):
            raise ValueError("receiver SPF requires its checked domain and identity")
        return self


class MailRoute(MailRecord):
    """Saved facts for one recipient domain and MX, without inferring enforcement."""

    observed_at: AwareDatetime
    recipient_domain: Label
    mx: Label
    sts_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9]{1,32}$")
    sts_mode: Literal["enforce", "testing", "none"] | None = None
    sts_max_age: int | None = Field(default=None, strict=True, ge=0, le=31557600)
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


# RFC 3986 §2 requires two hex digits per escape. In a TLS-RPT URI,
# RFC 8460 §3 additionally requires escaping comma, semicolon and '!'.
_INVALID_REPORT_URI = re.compile(r"[^A-Za-z0-9._~:/?#\[\]@$&'()*+=%-]|%(?![0-9A-Fa-f]{2})")
# RFC 6068 §6.2 includes a quoted-pair for a space. Address.addr_spec
# removes redundant quotes and escapes, so it cannot verify that spelling.
_QUOTED_LOCAL = re.compile(r'"(?:[\x21\x23-\x5b\x5d-\x7e]|\\[\x20-\x7e])+"')


def _mailbox_text(value: str) -> str:
    """A mailto destination carries one address. Never retain mail header parameters."""
    if not value.lower().startswith("mailto:"):
        return value
    # RFC 6068 §2, verified erratum 7919. & and = are data in the address.
    # The query delimiter remains excluded from this one-mailbox profile.
    if _INVALID_REPORT_URI.search(value) or any(ch in value for ch in "/?#[]"):
        raise ValueError("expected one reporting mailbox")
    return unquote(value[7:], errors="strict")


def _mailbox_spelling(value: str, address: str, mailbox: Address) -> bool:
    """Require a complete address without comments or trailing text."""
    if value.lower().startswith("mailto:") and address.startswith('"'):
        local, _, host = address.rpartition("@")
        return host == mailbox.domain and _QUOTED_LOCAL.fullmatch(local) is not None
    return mailbox.addr_spec == address


def _report_address(value: str) -> str:
    """Check the decoded address, keeping the supplied URI encoded for export."""
    address = _mailbox_text(value)
    try:
        mailbox = Address(addr_spec=address)
    except (MessageError, ValueError, IndexError, RecursionError) as exc:
        raise ValueError("invalid reporting mailbox") from exc
    if not mailbox.username or not HOSTNAME_PATTERN.fullmatch(mailbox.domain):
        raise ValueError("expected a mailbox with a reporting domain")
    if not _mailbox_spelling(value, address, mailbox):
        raise ValueError("unexpected text in reporting mailbox")
    return value


def _report_authority(value: str) -> str:
    """Check the full URI before removing private paths, queries and fragments."""
    if _INVALID_REPORT_URI.search(value) or value.count("#") > 1:
        raise ValueError("invalid TLS reporting URI")
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:
        raise ValueError("expected an HTTPS report destination without credentials")
    if any(ch in "[]" for ch in parts.path + parts.query + parts.fragment):
        raise ValueError("unescaped bracket in TLS reporting URI")
    return parts.netloc


def _tls_report_origin(value: str) -> str:
    """Keep only an HTTPS origin. HttpUrl already validates bracketed IPv6 literals."""
    origin = HttpUrl(f"https://{_report_authority(value)}")
    host = (origin.host or "").removesuffix(".")
    if not host.startswith("[") and not HOSTNAME_PATTERN.fullmatch(host):
        raise ValueError("invalid TLS reporting host")
    return str(origin).removesuffix("/")


def _mailto_domain(raw: str) -> str:
    """RFC 6068 §2(4). Convert only escaped non-ASCII hosts to IDNA."""
    if not re.fullmatch(r"(?:[A-Za-z0-9.-]|%[a-fA-F0-9]{2})+", raw):
        raise ValueError("invalid reporting domain")
    # URL parsers rewrite numeric hosts as IPv4. Preserve ASCII mailbox domains.
    if re.search(r"%[89a-fA-F]", raw):
        domain = HttpUrl(f"https://{raw}").host or ""
    else:
        domain = unquote(raw).lower()
    if not HOSTNAME_PATTERN.fullmatch(domain):
        raise ValueError("invalid reporting domain")
    return domain


def _tls_report_uri(value: object) -> str:
    """RFC 8460 §3 permits spaces and tabs around separators and requires a URI."""
    if not isinstance(value, str):
        raise ValueError("expected a TLS reporting URI")
    uri = value.strip(" \t")
    if uri.lower().startswith("https://"):
        return uri
    if not uri.lower().startswith("mailto:") or "@" not in uri:
        raise ValueError("expected a mailto or HTTPS reporting URI")
    # RFC 3986 §§6.2.2.1, 6.2.3. Preserve local-part case when merging duplicates.
    local, domain = uri[7:].rsplit("@", 1)
    return f"mailto:{local}@{_mailto_domain(domain)}"


ReportAddress = Annotated[str, Field(max_length=320), AfterValidator(_report_address)]
_ReportOrigin = Annotated[str, Field(max_length=2048), AfterValidator(_tls_report_origin)]
_TLSReportURI = Annotated[ReportAddress | _ReportOrigin, BeforeValidator(_tls_report_uri)]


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


class DeliveryContext(MailRecord):
    """Keep examination distinct from a signature verdict, even on a shared SMTP hop."""

    run_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    author_domain: Label | None = None
    message_sha256: Digest | None = None
    transport: MailSession | None = None
    policy: MailPolicy | None = None
    contacts: ReportDestinations | None = None
    route: MailRoute | None = None
    dkim_examination: DKIMExamination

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
