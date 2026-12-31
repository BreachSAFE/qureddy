# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved or live record set → normalized, timestamped answers → privacy-safe observation.

The producer reports DNSSEC status. Importing a record never validates a chain.
Only approved metadata and a record set digest leave the import boundary.
"""

from __future__ import annotations

import hashlib
import json
import operator
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from qureddy.core.dns_caa import CAAProjection, caa_metadata
from qureddy.core.dns_inventory import INVENTORY_QUESTIONS, DNSInventory, InventoryQuestion
from qureddy.core.dns_publication import DNSPublication  # noqa: TC001 -- Pydantic field
from qureddy.core.dns_tlsa import TLSAAssociation, tlsa_metadata
from qureddy.core.dnssec import dnssec_metadata

if TYPE_CHECKING:
    from collections.abc import Iterable

# RFC 1035 §§2.3.4, 3.1. A 255-octet wire name allows 253 ASCII characters without the root dot.
MAX_DNS_NAME = 253
# Limit diagnostic metadata on a single failed question, without retaining free text.
MAX_EDE_CODES = 32
# One shared budget for ancillary DS and DNSKEY lookups across all questions in a live transaction.
MAX_DS_QUERIES = 8
# Distinguish local signature checks from authenticated resolver assertions.
PINNED_SOURCE = "loopback-pinned-dnskey"
VALIDATOR_SOURCE = "loopback-validating-resolver"
_LABEL = re.compile(r"[A-Za-z0-9_-]{1,63}")
_RecordValue = Annotated[str, Field(max_length=65535, pattern=r"^[^\x00-\x08\x0a-\x1f\x7f]*$")]


class DNSResponse(BaseModel):
    """Provider-reported state of a single question, without raw TXT or key data."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    name: str
    rrtype: Literal["TXT", "MX", "TLSA", "RRSIG", "CAA"] | InventoryQuestion
    status: Literal["answer", "nodata", "nxdomain", "error"] = "answer"
    dnssec: Literal["secure", "insecure", "bogus", "indeterminate"] = "indeterminate"
    # RFC 8020 §2 denies the terminal name, never the alias at the original owner.
    alias_target_missing: bool = Field(default=False, strict=True, exclude_if=operator.not_)
    # Record where the source authenticated the absence of a delegation signer.
    unsigned_delegation: str | None = Field(
        default=None, min_length=1, max_length=MAX_DNS_NAME, exclude_if=operator.is_none
    )
    # An authenticated Opt-Out span proves absence of a secure path, not a zone cut.
    optout_span: str | None = Field(
        default=None, min_length=1, max_length=MAX_DNS_NAME, exclude_if=operator.is_none
    )
    dnskey_queries: tuple[str, ...] = Field(
        default=(), max_length=MAX_DS_QUERIES, exclude_if=operator.not_
    )
    ds_queries: tuple[str, ...] = Field(
        default=(), max_length=MAX_DS_QUERIES, exclude_if=operator.not_
    )
    # RFC 8914 diagnostics never change ordinary DNS response processing.
    ede_codes: tuple[Annotated[int, Field(strict=True, ge=0, le=65535)], ...] = Field(
        default=(), max_length=MAX_EDE_CODES, exclude_if=operator.not_
    )
    observed_at: AwareDatetime
    source: str = Field(pattern=r"^[A-Za-z0-9._-]{1,128}$")
    ttl: int | None = Field(default=None, strict=True, ge=0, le=2147483647)

    @model_validator(mode="after")
    def _consistent_verdict(self) -> DNSResponse:
        """A resolver can report validation failure without returning an answer."""
        if self.rrtype in INVENTORY_QUESTIONS and (
            not isinstance(self, DNSInventory) or self.source != VALIDATOR_SOURCE
        ):
            raise ValueError("DNSSEC inventory requires a live validating resolver")
        if self.alias_target_missing and self.status != "nxdomain":
            raise ValueError("a missing alias target requires NXDOMAIN")
        self._check_denial()
        self._check_query_trace()
        if self.ede_codes and self.status != "error":
            raise ValueError("only retain extended error codes for failed DNS lookups")
        if self.status == "error" and self.dnssec in {"secure", "insecure"}:
            raise ValueError("DNS lookup error cannot establish a secure or insecure response")
        return self

    def _check_denial(self) -> None:
        """Distinguish exact delegations from authenticated Opt-Out intervals."""
        if self.unsigned_delegation is not None and self.optout_span is not None:
            raise ValueError("ambiguous delegation proof")
        proof = self.unsigned_delegation or self.optout_span
        if proof is not None:
            if self.dnssec != "insecure":
                raise ValueError("expected an insecure response for delegation denial")
            self._check_enclosing(proof)

    def _check_query_trace(self) -> None:
        """A DNSKEY lookup can only follow a DS question for a direct child."""
        if self.denial_attempts > MAX_DS_QUERIES:
            raise ValueError("delegation proof exceeds the query budget")
        for child in self.ds_queries:
            self._check_enclosing(child)
        parents = [child.partition(".")[2] for child in self.ds_queries]
        for parent in self.dnskey_queries:
            if parent not in parents or not parent:
                raise ValueError("DNSKEY must belong to the direct parent of a DS question")
            parents.remove(parent)

    @property
    def denial_attempts(self) -> int:
        """Count wire requests even if a proof was incomplete or invalid."""
        return len(self.ds_queries) + len(self.dnskey_queries)

    def _check_enclosing(self, zone: str) -> None:
        """Only an enclosing, normalized zone may be associated with this question."""
        if self._owner(zone) != zone or "_" in zone:
            raise ValueError("expected a normalized delegation")
        if self.name != zone and not self.name.endswith(f".{zone}"):
            raise ValueError("delegation does not enclose question")

    @property
    def usable_response(self) -> bool:
        """Negative answers count as responses. Availability alone conveys no DNSSEC trust."""
        return self.status != "error" and self.dnssec != "bogus"

    @property
    def owner_exists(self) -> bool | None:
        """Use the original owner's existence only when the response is usable."""
        if not self.usable_response:
            return None
        return self.status != "nxdomain" or self.alias_target_missing

    @field_validator("name")
    @classmethod
    def _owner(cls, value: str) -> str:
        """Allow service labels while enforcing the wire name and label bounds."""
        name = value.removesuffix(".")
        if len(name) > MAX_DNS_NAME or any(
            not _LABEL.fullmatch(label) for label in name.split(".")
        ):
            raise ValueError("invalid DNS owner")
        return name.lower()

    @field_validator("observed_at")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


def dmarc_owner(host: str) -> str:
    """Return the policy question for one candidate domain (RFC 9989)."""
    return f"_dmarc.{host}"


def transport_owners(host: str) -> tuple[str, str]:
    """Return the MTA-STS indicator and TLS reporting owners (RFC 8461 and RFC 8460)."""
    return f"_mta-sts.{host}", f"_smtp._tls.{host}"


def response_for[Row: DNSResponse](records: Iterable[Row], owner: str, rrtype: str) -> Row | None:
    """Select the same exact question before and after redacting an RRset."""
    question = owner.lower().removesuffix("."), rrtype
    return next((row for row in records if (row.name, row.rrtype) == question), None)


class DNSObservation(DNSResponse, DNSInventory):
    """Keep record values out of public evidence. Bind RRSIG times to their capture."""

    rrset_sha256: str | None = Field(
        default=None, strict=True, pattern=r"^[0-9a-f]{64}$", exclude_if=operator.not_
    )
    publication: DNSPublication | None = Field(default=None, exclude_if=operator.is_none)
    caa: CAAProjection | None = Field(default=None, exclude_if=operator.is_none)
    tlsa: tuple[TLSAAssociation, ...] = Field(default=(), max_length=256, exclude_if=operator.not_)
    tlsa_malformed: bool = Field(default=False, strict=True, exclude_if=operator.not_)

    @model_validator(mode="after")
    def _matching_details(self) -> DNSObservation:
        if (self.rrset_sha256 is not None) != (self.status == "answer"):
            raise ValueError("expected an RRset digest only for DNS answers")
        if self.publication is not None:
            if not self.usable_response:
                raise ValueError("publication requires a usable response")
            self.publication.check_response(self.name, self.rrtype, self.status)
        self._check_answer_details()
        self._check_parent_ds_proof()
        return self

    def _check_parent_ds_proof(self) -> None:
        """A saved proof must describe the same absent DS and enclosing authority."""
        proof = self.parent_ds_proof
        if proof is None:
            return
        parent = proof.parent_zone
        if (
            self.source != VALIDATOR_SOURCE
            or self.rrtype != "DS"
            or self.status != "nodata"
            or self.dnssec not in {"secure", "insecure"}
            or self.name != proof.ds_owner
            or self._owner(parent) != parent
            or "_" in parent
            or not self.name.endswith(f".{parent}")
        ):
            raise ValueError("parent DS proof does not match its observation")

    def _check_answer_details(self) -> None:
        """Each projection belongs to one RR type and requires a positive answer."""
        answer_type = self.rrtype if self.status == "answer" else None
        if (self.caa is not None) != (answer_type == "CAA"):
            raise ValueError("expected CAA publication details only for CAA answers")
        if (self.tlsa or self.tlsa_malformed) and answer_type != "TLSA":
            raise ValueError("expected association digests only for TLSA answers")
        self.check_inventory(answer_type)
        for detail in self.details:
            if detail.signer is not None and self.source != VALIDATOR_SOURCE:
                raise ValueError("attached signatures require a live validating resolver")
            detail.check_capture(self.observed_at)


class DNSRecord(DNSResponse):
    """DNS RRset input. Distinguish no data, no name and a failed observation."""

    values: tuple[_RecordValue, ...] = Field(default=(), max_length=256, repr=False)

    @field_validator("values")
    @classmethod
    def _canonical(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(set(values)))

    @model_validator(mode="after")
    def _consistent(self) -> DNSRecord:
        if bool(self.values) != (self.status == "answer"):
            raise ValueError("DNS response state contradicts saved records")
        return self

    @property
    def digest(self) -> str | None:
        """Only a positive answer has an RRset to fingerprint, independent of wire order."""
        if not self.values:
            return None
        payload = json.dumps(self.values, separators=(",", ":"))
        return hashlib.sha256(payload.encode()).hexdigest()

    def observation(self, *, publication: DNSPublication | None = None) -> DNSObservation:
        """Discard addresses, URI paths, key bytes and unrelated TXT before export."""
        digests, malformed = tlsa_metadata(self.values) if self.rrtype == "TLSA" else ((), False)
        fields = self.model_dump(exclude={"values"})
        if self.rrtype == "RRSIG":
            fields["details"] = dnssec_metadata(self)
        return DNSObservation.model_validate(
            fields
            | {
                "rrset_sha256": self.digest,
                "publication": publication,
                "caa": caa_metadata(self.values) if self.rrtype == "CAA" and self.values else None,
                "tlsa": digests,
                "tlsa_malformed": malformed,
            }
        )


class ValidatorRecord(DNSRecord, DNSInventory):
    """Keep live projections out of snapshot input and raw values out of serialization."""

    values: tuple[_RecordValue, ...] = Field(default=(), max_length=256, repr=False, exclude=True)
