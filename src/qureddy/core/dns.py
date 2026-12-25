# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved record set → normalized, timestamped answers → privacy-safe observation.

The producer reports DNSSEC status. Importing a record never validates a chain.
Only approved metadata and a record set digest leave the import boundary.
"""

from __future__ import annotations

import hashlib
import json
import operator
import re
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from qureddy.core.dns_policy import DNSPolicyDetail
from qureddy.core.dnssec import DNSSECDetail

_Detail = DNSSECDetail | DNSPolicyDetail
_MAX_NAME = 253
_LABEL = re.compile(r"[A-Za-z0-9_-]{1,63}")
_RecordValue = Annotated[str, Field(max_length=65535, pattern=r"^[^\x00-\x08\x0a-\x1f\x7f]*$")]


class DNSResponse(BaseModel):
    """Provider-reported state of a single question, without raw TXT or key data."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    name: str
    rrtype: Literal["TXT", "MX", "TLSA", "CAA", "DNSKEY", "RRSIG", "DS"]
    status: Literal["answer", "nodata", "nxdomain", "error"] = "answer"
    dnssec: Literal["secure", "insecure", "bogus", "indeterminate"] = "indeterminate"
    observed_at: AwareDatetime
    source: str = Field(pattern=r"^[A-Za-z0-9._-]{1,128}$")
    ttl: int | None = Field(default=None, strict=True, ge=0, le=2147483647)

    @property
    def usable_response(self) -> bool:
        """Negative answers count as responses. Availability alone conveys no DNSSEC trust."""
        return self.status != "error" and self.dnssec != "bogus"

    @field_validator("name")
    @classmethod
    def _owner(cls, value: str) -> str:
        """Allow service labels while enforcing the wire name and label bounds."""
        name = value.removesuffix(".")
        if len(name) > _MAX_NAME or any(not _LABEL.fullmatch(label) for label in name.split(".")):
            raise ValueError("invalid DNS owner")
        return name.lower()

    @field_validator("observed_at")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)


class DNSObservation(DNSResponse):
    """Derived public metadata. No record values can appear on this side of the boundary."""

    details: tuple[_Detail, ...] = Field(default=(), max_length=256, exclude_if=operator.not_)

    @model_validator(mode="after")
    def _matching_details(self) -> DNSObservation:
        if self.details and self.status != "answer":
            raise ValueError("only DNS answers can have details")
        if any(item.rrtype != self.rrtype for item in self.details):
            raise ValueError("inconsistent DNS detail type")
        if self.rrtype == "CAA" and len(self.details) > 1:
            raise ValueError("expected a single CAA owner summary")
        return self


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
    def digest(self) -> str:
        """Stable record content identity independent of wire order."""
        payload = json.dumps(self.values, separators=(",", ":"))
        return hashlib.sha256(payload.encode()).hexdigest()

    def observation(self, *, details: tuple[_Detail, ...] = ()) -> DNSObservation:
        """Discard addresses, URI paths, key bytes and unrelated TXT before export."""
        return DNSObservation.model_validate(
            self.model_dump(exclude={"values"}) | {"details": details}
        )
