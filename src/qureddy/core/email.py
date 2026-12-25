# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Sanitized observations from a message or a saved receipt.

    saved verifier → signature evidence → key, verdict and method assessment
    mail logs      → one transport receipt
    Google export  → domain rates and compliance, never a per-message result

Raw mail stays out of these records. Local checks require an explicit saved key.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, StrictBool, model_validator
from pydantic.json_schema import SkipJsonSchema

from qureddy.core.email_compliance import PostmasterAssessment
from qureddy.core.email_policy import DeliveryContext, Digest, DKIMExamination, Label, MailRecord

OFFLINE_DKIM_SOURCE = "Checked against supplied DKIM key"
_ED25519_PUBLIC_BITS = 256
type DKIMVerdict = Literal["pass", "fail", "temporary_error", "unchecked"]
DKIMPolicy = Literal["prohibited", "below_recommendation", "no_conflict", "unknown"]


class SigningKey(MailRecord):
    """Identify the actual key even when a selector is reused."""

    owner: Label
    algorithm: Literal["RSA", "Ed25519"]
    bits: int = Field(strict=True, gt=0)
    spki_sha256: Digest


class DKIMSignature(MailRecord):
    """One signature bound to its message, with an optional verifier result and key."""

    verified: StrictBool | None
    verifier: Label | None = None
    verified_at: AwareDatetime | None = None
    reason: (
        Literal["bad_signature", "revoked", "no_key", "temporary_error", "expired", "unchecked"]
        | None
    ) = None
    domain: Label
    selector: Label
    from_domain: Label
    from_domain_match: StrictBool
    signature_algorithm: Literal["rsa-sha256", "ed25519-sha256", "rsa-sha1"]
    signed_headers: tuple[Label, ...] = Field(min_length=1, max_length=256)
    canonicalization: str = Field(pattern=r"^(simple|relaxed)(/(simple|relaxed))?$")
    signed_at: AwareDatetime | None
    expires_at: AwareDatetime | None
    body_length_limit: int | None = Field(strict=True, ge=0)
    signature_sha256: Digest
    message_sha256: Digest
    public_key: SigningKey | None

    @model_validator(mode="after")
    def _bind_key(self) -> DKIMSignature:
        # RFC 6376 section 3.5 binds x= to t=. A historical verdict remains valid
        # evidence after expiration, so never compare either value with today's clock.
        if self.signed_at and self.expires_at and self.expires_at <= self.signed_at:
            raise ValueError("DKIM expiration must follow signing time")
        if self.from_domain_match != (self.from_domain.lower() == self.domain.lower()):
            raise ValueError("inconsistent From domain match")
        if self.verified and "from" not in {h.lower() for h in self.signed_headers}:
            raise ValueError("verified signature must cover From")
        self._validate_result()
        return self

    def _validate_result(self) -> None:
        """Separate incomplete verification from a recorded negative result."""
        if self.verified and self.reason:
            raise ValueError("success and failure reason disagree")
        if (self.verified is None) != (self.reason in {"unchecked", "temporary_error"}):
            raise ValueError("inconclusive signature requires a matching reason")
        if self.public_key is None:
            self._check_missing_key()
            return
        if self.reason in {"no_key", "revoked"}:
            raise ValueError("key material contradicts missing key")
        self._validate_key(self.public_key)

    def _check_missing_key(self) -> None:
        """RFC 6376 §6.1.1 allows expiry rejection before key retrieval (§6.1.2)."""
        if self.reason in {"unchecked", "temporary_error", "no_key", "revoked"}:
            return
        if self.reason != "expired" or self.expires_at is None:
            raise ValueError("missing signing key without a reason")

    def _validate_key(self, key: SigningKey) -> None:
        # RFC 8463 section 3 defines a 32-octet Ed25519 public key.
        if self.signature_algorithm.split("-")[0] != key.algorithm.lower():
            raise ValueError("DKIM signature and key algorithms disagree")
        if key.algorithm == "Ed25519" and key.bits != _ED25519_PUBLIC_BITS:
            raise ValueError("invalid Ed25519 public key size")
        owner = f"{self.selector}._domainkey.{self.domain}"
        if owner.lower() != key.owner.lower():
            raise ValueError("DKIM key owner does not match signature")

    @property
    def verdict(self) -> DKIMVerdict:
        """Group the saved outcome independently of per-signature failure detail."""
        if self.verified is not None:
            return "pass" if self.verified else "fail"
        return "unchecked" if self.reason == "unchecked" else "temporary_error"

    @property
    def expiry(self) -> Literal["not_set", "unknown", "expired", "valid"]:
        """RFC 6376 §3.5. Compare x= to the verification instant, never the import clock."""
        if self.expires_at is None:
            return "not_set"
        if self.verified_at is None:
            return "unknown"
        return "expired" if self.verified_at > self.expires_at else "valid"

    def result_label(self, source: str) -> str:
        """A name in an imported receipt cannot establish a local verification."""
        if self.verdict == "unchecked":
            return "unchecked (verification not performed)"
        if source == OFFLINE_DKIM_SOURCE:
            return "Supplied key check passed" if self.verified else "Supplied key check failed"
        return self._saved_result()

    def _saved_result(self) -> str:
        """A verifier may accept a signature past x=. Preserve its original decision."""
        if self.verified:
            label = "reported success"
        else:
            label = "failed verification" if self.verified is False else "inconclusive"
            if self.reason:
                label += f" ({self.reason})"
        expiry = self.expiry
        if expiry == "not_set":
            return label
        if expiry == "unknown":
            return f"{label}. Expiration at verification time unknown"
        when = "past" if expiry == "expired" else "at or before"
        return f"{label}. Recorded verification time was {when} expiration"


class DKIMAssessment(MailRecord):
    """Keep the saved verifier verdict separate from the method and size policy."""

    domain: Label
    selector: Label
    spki_sha256: Digest | None
    verdict: DKIMVerdict
    policy: DKIMPolicy
    reasons: tuple[str, ...]

    def eligible_for(self, sig: DKIMSignature) -> bool:
        """Only this signature's pass may support its alignment and body coverage."""
        return (
            sig.verified is True
            and self.verdict == "pass"
            and self.policy == "no_conflict"
            and sig.public_key is not None
            and sig.public_key.spki_sha256 == self.spki_sha256
            and sig.domain.lower() == self.domain
            and sig.selector.lower() == self.selector
            and sig.expiry in {"not_set", "valid"}
        )

    @property
    def explanation(self) -> str:
        """Avoid implying that acceptable parameters prove signature validity."""
        return " ".join(self.reasons) or "No conflict observed in the supplied method and size."


class MailDelivery(DeliveryContext):
    """A single object or bounded array of signatures on one message."""

    dkim: DKIMSignature | Annotated[tuple[DKIMSignature, ...], Field(max_length=32)] | None = None
    dkim_examination: SkipJsonSchema[DKIMExamination] = Field(init=False, exclude=True)

    @model_validator(mode="before")
    @classmethod
    def _derive_examination(cls, raw: object) -> object:
        """The importer derives examination from dkim. A receipt cannot assert both."""
        if not isinstance(raw, dict) or "dkim_examination" in raw:
            raise ValueError("expected a delivery without a derived examination state")
        signatures = raw.get("dkim")
        state = "unexamined"
        if signatures is not None:
            state = "signed" if signatures else "unsigned"
        return {**raw, "dkim_examination": state}

    @property
    def signatures(self) -> tuple[DKIMSignature, ...]:
        """Order by signature digest so input order has no effect on evidence refs."""
        if self.dkim is None:
            return ()
        if isinstance(self.dkim, DKIMSignature):
            return (self.dkim,)
        return tuple(sorted(self.dkim, key=lambda sig: sig.signature_sha256))

    @model_validator(mode="after")
    def _bind_message(self) -> MailDelivery:
        signatures = self.signatures
        domain, has_message = self._message_scope(signatures)
        if self.dkim is None and not any((self.transport, self.policy, self.route, self.contacts)):
            raise ValueError("no saved mail observations")
        self._bind_policy(domain, has_message)
        self._check_keys(signatures)
        return self

    def _message_scope(self, signatures: tuple[DKIMSignature, ...]) -> tuple[str, bool]:
        """Merge the explicit author and digest with the identities on every signature."""
        domains = {sig.from_domain.lower() for sig in signatures}
        messages = {sig.message_sha256 for sig in signatures}
        if self.author_domain:
            domains.add(self.author_domain.lower())
        if self.message_sha256:
            messages.add(self.message_sha256)
        if len(domains) != 1 or (self.dkim is not None and len(messages) != 1):
            raise ValueError("delivery requires one author domain and one message")
        return next(iter(domains)), bool(messages)

    @staticmethod
    def _check_keys(signatures: tuple[DKIMSignature, ...]) -> None:
        """A shared public key has one type and size across all uses."""
        if len({sig.signature_sha256 for sig in signatures}) != len(signatures):
            raise ValueError("duplicate signature digest")
        keys: dict[str, tuple[str, int]] = {}
        for sig in signatures:
            if key := sig.public_key:
                material = (key.algorithm, key.bits)
                if keys.setdefault(key.spki_sha256, material) != material:
                    raise ValueError("inconsistent metadata for the same public key")

    def context(self) -> DeliveryContext:
        """Bind the assessed domain to From, even when all signers are delegated."""
        fields = {name: getattr(self, name) for name in DeliveryContext.model_fields}
        if first := next(iter(self.signatures), None):
            fields.update(
                author_domain=first.from_domain.lower(), message_sha256=first.message_sha256
            )
        return DeliveryContext.model_validate(fields)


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


def _valid_delivery_filter(expression: str) -> bool:
    """An unfiltered error rate is valid. A supplied reason must belong to its error type."""
    if not expression:
        return True
    match = _DELIVERY_FILTER.fullmatch(expression)
    if not match:
        return False
    error_type, reason = match.groups()
    return reason is None or reason in _ERROR_REASONS[error_type]


class RateDefinition(MailRecord):
    """Google v2 rate family and the dimensions that define one time series."""

    kind: Literal["AUTH_SUCCESS_RATE", "TLS_ENCRYPTION_RATE", "DELIVERY_ERROR_RATE", "SPAM_RATE"]
    filter: str = Field(max_length=160)

    @property
    def series(self) -> tuple[str, str]:
        """Ignore insignificant spaces when deduplicating metrics."""
        return self.kind, self.filter.replace(" ", "")

    @model_validator(mode="after")
    def _match_filter(self) -> RateDefinition:
        if self.kind == "AUTH_SUCCESS_RATE":
            valid = bool(re.fullmatch(r'auth_type *= *"(spf|dkim|dmarc)"', self.filter))
        elif self.kind == "TLS_ENCRYPTION_RATE":
            valid = bool(re.fullmatch(r'traffic_direction *= *"(inbound|outbound)"', self.filter))
        elif self.kind == "DELIVERY_ERROR_RATE":
            valid = _valid_delivery_filter(self.filter)
        else:
            valid = not self.filter
        if not valid:
            raise ValueError("metric and filter disagree")
        return self


class DailyRate(RateDefinition):
    """One observed fraction. Missing measurements are never materialized as zero."""

    day: date
    rate: float = Field(strict=True, ge=0, le=1)


class RateQuery(MailRecord):
    """Keep requested dates and metric names, without any account or pagination token."""

    dates: tuple[date, ...] = Field(min_length=1, max_length=366)
    metrics: dict[Label, RateDefinition] = Field(min_length=1, max_length=100)

    def validate_rows(self, rows: tuple[DailyRate, ...]) -> None:
        """Reject rows outside the request before counting omissions."""
        days = set(self.dates)
        series = {metric.series for metric in self.metrics.values()}
        if len(days) != len(self.dates) or len(series) != len(self.metrics):
            raise ValueError("duplicate requested metric or date")
        if any(row.day not in days or row.series not in series for row in rows):
            raise ValueError("measurement outside requested scope")


class PostmasterReport(PostmasterAssessment):
    """Absent, empty and paginated responses are different coverage states."""

    domain: Label
    daily: tuple[DailyRate, ...] | None = None
    partial: StrictBool = False
    query: RateQuery | None = None
    parent_only: Label | None = None
    daily_error: int | None = Field(default=None, strict=True, ge=400, le=599)
    compliance_error: int | None = Field(default=None, strict=True, ge=400, le=599)

    @property
    def assessment(self) -> PostmasterAssessment | None:
        """Select only the reported conclusions for downstream finding identity."""
        if not self.compliance and not self.verdicts:
            return None
        return PostmasterAssessment(compliance=self.compliance or None, verdicts=self.verdicts)

    @property
    def missing(self) -> int | None:
        """Count omitted date and metric pairs only when a request is available."""
        if self.query is None:
            return None
        return len(self.query.dates) * len(self.query.metrics) - len(self.daily or ())

    @property
    def supplied(self) -> bool:
        """Even an empty response or recorded provider error carries coverage."""
        return any(
            value is not None
            for value in (
                self.daily,
                self.compliance,
                self.verdicts or None,
                self.daily_error,
                self.compliance_error,
                self.parent_only,
            )
        )

    @model_validator(mode="after")
    def _check_rates(self) -> PostmasterReport:
        if self.partial and self.daily is None:
            raise ValueError("pagination requires a daily response")
        rows = self.daily or ()
        if len({(r.day, r.series) for r in rows}) != len(rows):
            raise ValueError("duplicate Postmaster daily metric")
        if self.query:
            self.query.validate_rows(rows)
        if self.daily_error and self.daily is not None and not self.partial:
            raise ValueError("an interrupted query cannot be complete")
        return self

    @model_validator(mode="after")
    def _check_compliance(self) -> PostmasterReport:
        has_data = self.compliance is not None or bool(self.verdicts)
        if self.compliance_error and (has_data or self.parent_only):
            raise ValueError("contradictory compliance error")
        if self.parent_only and (
            has_data or not self.domain.lower().endswith("." + self.parent_only.lower())
        ):
            raise ValueError("invalid parent-only compliance data")
        return self


# Renderers receive exactly one scoped payload per observation.
EmailObservation = DKIMSignature | DeliveryContext | PostmasterReport


class EmailReceipt(MailRecord):
    """The offline import boundary. Both scopes must describe the requested domain."""

    local: MailDelivery | None = None
    postmaster: PostmasterReport | None = None
