# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Sanitized observations from a message or a saved receipt.

    saved verifier → signatures per delivery → consistent keys per receipt → assessment
    mail logs      → one transport receipt
    Google export  → domain rates and compliance, never a per-message result

Raw mail stays out of these records. Local checks distinguish supplied keys from live DNS answers.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, StrictBool, model_validator
from pydantic.json_schema import SkipJsonSchema

from qureddy.core.dns import DNSRecord  # noqa: TC001 -- receipt field
from qureddy.core.email_policy import (
    DeliveryContext,
    Digest,
    DKIMExamination,
    DKIMPolicy,
    Label,
    MailRecord,
    SigningKey,
    signing_policy,
)
from qureddy.core.email_provider import DailyRate as DailyRate  # noqa: PLC0414
from qureddy.core.email_provider import PostmasterReport as PostmasterReport  # noqa: PLC0414
from qureddy.core.email_provider import RateDefinition as RateDefinition  # noqa: PLC0414
from qureddy.core.email_provider import RateQuery as RateQuery  # noqa: PLC0414
from qureddy.core.email_sts import STSObservation

DNS_DKIM_SOURCE = "DKIM verification using DNS"
OFFLINE_DKIM_SOURCE = "Checked against supplied DKIM key"
_ED25519_PUBLIC_BITS = 256
type DKIMVerdict = Literal["pass", "fail", "temporary_error", "unchecked"]


def bimi_owner(domain: str) -> str:
    """The default assertion belongs to the exact publisher, never its parent."""
    return f"default._bimi.{domain}"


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
        if self.key_owner != key.owner.lower():
            raise ValueError("DKIM key owner does not match signature")

    @property
    def key_owner(self) -> str:
        """Use the same TXT question for lookup, key binding and report attribution."""
        return f"{self.selector}._domainkey.{self.domain}".lower()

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
        if source == DNS_DKIM_SOURCE:
            reason = f" ({self.reason.replace('_', ' ')})" if self.reason else ""
            return f"DNS key check {self.verdict}{reason}"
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
        """Only an eligible pass on this method and key supports coverage (RFC 8301 §3)."""
        actual_policy, _ = signing_policy(sig.signature_algorithm, sig.public_key)
        return (
            sig.verified is True
            and self.verdict == "pass"
            and self.policy == actual_policy == "no_conflict"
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


def _check_key_metadata(signatures: Iterable[DKIMSignature]) -> None:
    """Scoring and inventory must agree on each key, even across selectors."""
    keys: dict[str, tuple[str, int]] = {}
    for sig in signatures:
        if key := sig.public_key:
            material = (key.algorithm, key.bits)
            if keys.setdefault(key.spki_sha256, material) != material:
                raise ValueError("inconsistent metadata for the same public key")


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
        if self.unbound_message:
            self._validate_unbound()
            return self
        signatures = self.signatures
        domain, has_message = self._message_scope(signatures)
        if self.dkim is None and not any(
            (self.transport, self.policy, self.route, self.contacts, self.format_issues)
        ):
            raise ValueError("no saved mail observations")
        self._bind_policy(domain, has_message)
        if len({sig.signature_sha256 for sig in signatures}) != len(signatures):
            raise ValueError("duplicate signature digest")
        _check_key_metadata(signatures)
        return self

    def _validate_unbound(self) -> None:
        """Only file identity and format observations survive an unreadable author."""
        claims = (
            self.author_domain,
            self.transport,
            self.policy,
            self.route,
            self.contacts,
            self.arc,
            self.content_protection,
            self.received_protocols,
            self.source,
        )
        if not self.message_sha256 or self.dkim is not None or any(claims):
            raise ValueError("unbound message requires a digest without identity claims")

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

    def context(self) -> DeliveryContext:
        """Bind the assessed domain to From, even when all signers are delegated."""
        fields = {name: getattr(self, name) for name in DeliveryContext.model_fields}
        if first := next(iter(self.signatures), None):
            fields.update(
                author_domain=first.from_domain.lower(), message_sha256=first.message_sha256
            )
        return DeliveryContext.model_validate(fields)


# Renderers receive exactly one scoped payload per observation.
EmailObservation = DKIMSignature | DeliveryContext | PostmasterReport | STSObservation


class EmailReceipt(MailRecord):
    """Bind all reports and deliveries to one domain. A batch never replaces local."""

    local: MailDelivery | None = None
    postmaster: PostmasterReport | None = None

    deliveries: tuple[MailDelivery, ...] = Field(default=(), max_length=64)
    domain: Label | None = None
    dns: tuple[DNSRecord, ...] = Field(default=(), max_length=256)
    sts_policy: str | None = Field(default=None, max_length=65536)

    @property
    def messages(self) -> tuple[MailDelivery, ...]:
        """Canonical order also stabilizes coverage and repeated signature references."""
        if self.local:
            return (self.local,)
        return tuple(sorted(self.deliveries, key=lambda message: message.run_id))

    @model_validator(mode="after")
    def _validate_sources(self) -> EmailReceipt:
        if self.local and self.deliveries:
            raise ValueError("provide local or deliveries")
        if len({row.run_id for row in self.deliveries}) != len(self.deliveries):
            raise ValueError("duplicate delivery identifier")
        if len(self.deliveries) > 1:
            _check_key_metadata(sig for row in self.deliveries for sig in row.signatures)
        return self

    @model_validator(mode="after")
    def _validate_snapshot(self) -> EmailReceipt:
        if any(row.rrtype not in {"TXT", "MX", "TLSA"} for row in self.dns):
            raise ValueError("unsupported email policy record type")
        if len({(row.name, row.rrtype) for row in self.dns}) != len(self.dns):
            raise ValueError("duplicate DNS question")
        if not self.dns:
            if self.sts_policy is not None:
                raise ValueError("policy requires a DNS snapshot")
            return self
        if not self.domain:
            raise ValueError("DNS observations require a domain")
        host = self.domain.lower().removesuffix(".")
        if not any(self._publisher_record(row.name, host) for row in self.dns):
            raise ValueError("no DNS observations bound to the requested domain")
        return self

    @staticmethod
    def _publisher_record(name: str, host: str) -> bool:
        """Anchor every snapshot to an actual observation for the requested publisher."""
        return name in {
            host,
            f"_dmarc.{host}",
            f"_mta-sts.{host}",
            f"_smtp._tls.{host}",
            bimi_owner(host),
        }
