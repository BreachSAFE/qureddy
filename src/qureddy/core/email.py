# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Sanitized evidence supplied by the mail lab.

    signed message → signature and key identity
    mail logs      → one transport receipt
    Google export  → domain rates and compliance, never a per-message result

The importer takes verifier statements. It never reads message bytes or secrets.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    IPvAnyAddress,
    StrictBool,
    field_validator,
    model_validator,
)

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Label = Annotated[str, Field(pattern=r"^[a-zA-Z0-9._-]{1,253}$")]
ReportAddress = Annotated[str, Field(pattern=r"^(mailto:)?[\w.+-]+@[\w.-]+$", max_length=320)]


class _Record(BaseModel):
    """Reject unknown fields at every nesting level of a receipt."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class SigningKey(_Record):
    """Identify the actual key even when a selector is reused."""

    owner: Label
    algorithm: Literal["RSA", "Ed25519"]
    bits: int = Field(strict=True, gt=0)
    spki_sha256: Digest


class DKIMSignature(_Record):
    """One verifier result bound to its signing key and message digest."""

    verified: StrictBool
    domain: Label
    selector: Label
    from_domain: Label
    from_domain_match: StrictBool
    signature_algorithm: Literal["rsa-sha256", "ed25519-sha256", "rsa-sha1"]
    signed_headers: tuple[Label, ...] = Field(min_length=1, max_length=256)
    canonicalization: str = Field(pattern=r"^(simple|relaxed)(/(simple|relaxed))?$")
    signed_at: AwareDatetime | None
    expires_at: AwareDatetime | None
    body_length_limit: int | None = Field(ge=0)
    signature_sha256: Digest
    message_sha256: Digest
    public_key: SigningKey

    @model_validator(mode="after")
    def _bind_key(self) -> DKIMSignature:
        # RFC 6376 section 3.5 binds x= to t=. A historical verdict remains valid
        # evidence after expiration, so never compare either value with today's clock.
        if self.signed_at and self.expires_at and self.expires_at <= self.signed_at:
            raise ValueError("DKIM expiration must follow signing time")
        # RFC 8463 section 3 defines a 32-octet Ed25519 public key.
        if self.signature_algorithm.split("-")[0] != self.public_key.algorithm.lower():
            raise ValueError("DKIM signature and key algorithms disagree")
        if self.public_key.algorithm == "Ed25519" and self.public_key.bits != 256:
            raise ValueError("invalid Ed25519 public key size")
        owner = f"{self.selector}._domainkey.{self.domain}"
        if owner.lower() != self.public_key.owner.lower():
            raise ValueError("DKIM key owner does not match signature")
        if self.from_domain_match != (self.from_domain.lower() == self.domain.lower()):
            raise ValueError("inconsistent From domain match")
        if self.verified and "from" not in {h.lower() for h in self.signed_headers}:
            raise ValueError("verified signature must cover From")
        return self


class DKIMAssessment(_Record):
    """A rule conclusion for a signing identity. The verifier owns the original result."""

    domain: Label
    selector: Label
    spki_sha256: Digest | None
    policy: Literal["prohibited", "below_recommendation", "no_conflict", "unknown"]
    reasons: tuple[str, ...]

    @property
    def explanation(self) -> str:
        """Avoid implying that acceptable parameters prove signature validity."""
        return " ".join(self.reasons) or "No conflict observed in the supplied method and size."


class MailSession(_Record):
    """A saved SMTP session, with no domain-wide negotiation claim."""

    utc: AwareDatetime
    client_ip: IPvAnyAddress
    receiver_ip: IPvAnyAddress
    public_sending_ip: None
    tls: Label
    cipher: Label
    group: Label | None


class MailPolicy(_Record):
    """Published controls carry no receiver pass rate."""

    dmarc: Literal["none", "quarantine", "reject"]
    adkim: Literal["s", "r"]
    aspf: Literal["s", "r"]
    spf: str = Field(pattern=r"^v=spf1[ -~]*$", max_length=2048)
    receiver_dmarc: None
    receiver_spf: None


def _tls_report_origin(value: str) -> str:
    """RFC 8460 §3. Keep only the HTTPS origin, even in machine-readable evidence."""
    if any(ch.isspace() or ord(ch) < 32 or ch == "\\" for ch in value):
        raise ValueError("invalid TLS reporting URI")
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc:
        raise ValueError("expected an HTTPS report destination without credentials")
    # Drop paths, queries and fragments before a URL can reach evidence or diagnostics.
    origin = HttpUrl(f"https://{parts.netloc}")
    return str(origin).removesuffix("/")


_ReportOrigin = Annotated[str, Field(max_length=2048), AfterValidator(_tls_report_origin)]


class ReportDestinations(_Record):
    """Published destinations do not establish administrator identity."""

    administrator: None
    dmarc_reports: tuple[ReportAddress, ...]
    tls_reports: tuple[ReportAddress | _ReportOrigin, ...]

    @field_validator("tls_reports")
    @classmethod
    def _unique_destinations(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Multiple report paths may reduce to the same public origin."""
        return tuple(dict.fromkeys(values))


class MailDelivery(_Record):
    """A sanitized delivery binds the signature, policy and session to one run."""

    run_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    dkim: DKIMSignature
    transport: MailSession
    policy: MailPolicy
    contacts: ReportDestinations


# Google Postmaster v2 MetricDefinition. Each error type has its own reasons.
_ERROR_REASONS = {
    "reject": {
        "bad_attachment",
        "bad_or_missing_ptr_record",
        "ip_in_rbls",
        "low_domain_reputation",
        "low_ip_reputation",
        "spammy_content",
        "stamp_policy_error",
        "other",
    },
    "temp_fail": {"anomalous_traffic_pattern", "other"},
}
_DELIVERY_FILTER = re.compile(
    r'error_type *= *"(reject|temp_fail)"(?: +AND +error_reason *= *"([a-z_]+)")?'
)


class DailyRate(_Record):
    """A single named rate from the matching Postmaster query and date."""

    day: date
    kind: Literal["AUTH_SUCCESS_RATE", "TLS_ENCRYPTION_RATE", "DELIVERY_ERROR_RATE", "SPAM_RATE"]
    filter: str = Field(max_length=160)
    rate: float = Field(strict=True, ge=0, le=1)

    @model_validator(mode="after")
    def _match_filter(self) -> DailyRate:
        if self.kind == "AUTH_SUCCESS_RATE":
            valid = bool(re.fullmatch(r'auth_type *= *"(spf|dkim|dmarc)"', self.filter))
        elif self.kind == "TLS_ENCRYPTION_RATE":
            valid = bool(re.fullmatch(r'traffic_direction *= *"(inbound|outbound)"', self.filter))
        elif self.kind == "DELIVERY_ERROR_RATE" and self.filter:
            match = _DELIVERY_FILTER.fullmatch(self.filter)
            valid = bool(match and (not match[2] or match[2] in _ERROR_REASONS[match[1]]))
        else:
            valid = not self.filter
        if not valid:
            raise ValueError("metric and filter disagree")
        return self


class PostmasterReport(_Record):
    """Absent, empty and paginated responses are different coverage states."""

    domain: Label
    compliance: dict[Label, Literal["COMPLIANT", "NEEDS_WORK", "STATE_UNSPECIFIED"]] | None = None
    daily: tuple[DailyRate, ...] | None = None
    partial: StrictBool = False

    @model_validator(mode="after")
    def _check_rates(self) -> PostmasterReport:
        if self.partial and self.daily is None:
            raise ValueError("pagination requires a daily response")
        rows = self.daily or ()
        if len({(r.day, r.kind, r.filter.replace(" ", "")) for r in rows}) != len(rows):
            raise ValueError("duplicate Postmaster daily metric")
        return self


class EmailReceipt(_Record):
    """The offline import boundary. Both scopes must describe the requested domain."""

    local: MailDelivery | None = None
    postmaster: PostmasterReport | None = None
