# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved owner → CAA restrictions and TLSA association metadata.

Retain only counts, controlled labels and numeric fields. No parent search, DNSSEC
validation, issuance decision or peer comparison is performed by this projection.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Annotated, Literal
from urllib.parse import urlsplit

import dns.exception
import dns.rdata
from dns.rdtypes.ANY.CAA import CAA
from dns.rdtypes.ANY.TLSA import TLSA
from pydantic import BaseModel, ConfigDict, Field, model_validator

from qureddy.core.target_models import HOSTNAME_PATTERN

if TYPE_CHECKING:
    from qureddy.core.dns import DNSRecord

_FROZEN = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
_Count = Annotated[int, Field(strict=True, ge=0, le=256)]
_Octet = Annotated[int, Field(strict=True, ge=0, le=255)]
_Control = Literal["absent", "no_issuance", "issuers_listed"]
_Scheme = Literal["mailto", "http", "https"]
_CRITICAL = 0x80
_PARAMETER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?[ \t]*=[ \t]*[!-:<-~]*")
_USAGE = {0: "PKIX-TA", 1: "PKIX-EE", 2: "DANE-TA", 3: "DANE-EE"}
_SELECTOR = {0: "Cert", 1: "SPKI"}
_MATCHING = {0: "Full", 1: "SHA-256", 2: "SHA-512"}
_LENGTH = {1: 32, 2: 64}


class TLSADetail(BaseModel):
    """RFC 6698 §2 and RFC 7671 §2. Full associations have variable length."""

    model_config = _FROZEN
    rrtype: Literal["TLSA"] = "TLSA"
    usage: _Octet
    selector: _Octet
    matching_type: _Octet
    association_bytes: int = Field(strict=True, ge=1, le=65532)

    @model_validator(mode="after")
    def _check_length(self) -> TLSADetail:
        """Replayed digests obey the same length constraints as parsed DNS data."""
        expected = _LENGTH.get(self.matching_type)
        if expected and self.association_bytes != expected:
            raise ValueError("Inconsistent TLSA association length.")
        return self

    def display(self) -> str:
        """Present a saved association without claiming the peer matched it."""
        return (
            f"TLSA {_USAGE.get(self.usage, 'unknown')}({self.usage}) "
            f"{_SELECTOR.get(self.selector, 'unknown')}({self.selector}) "
            f"{_MATCHING.get(self.matching_type, 'unknown')}({self.matching_type}) "
            f"· {self.association_bytes} bytes · peer match unverified"
        )


class CAADetail(BaseModel):
    """One owner's issue restrictions. Distinct counts exclude all issuer parameters."""

    model_config = _FROZEN
    rrtype: Literal["CAA"] = "CAA"
    issue: _Control
    issue_issuers: _Count
    wildcard: _Control
    wildcard_issuers: _Count
    wildcard_source: Literal["issue", "issuewild", "absent"]
    iodef_schemes: tuple[_Scheme, ...] = Field(max_length=3)
    unknown_critical: _Count

    @model_validator(mode="after")
    def _check_controls(self) -> CAADetail:
        """Do not let replay alter wildcard precedence or contradict issuer counts."""
        for outcome, count in (
            (self.issue, self.issue_issuers),
            (self.wildcard, self.wildcard_issuers),
        ):
            if (outcome == "issuers_listed") != bool(count):
                raise ValueError("Inconsistent CAA issuer count.")
        if self.wildcard_source != "issuewild":
            expected = "absent" if self.issue == "absent" else "issue"
            if self.wildcard_source != expected or (self.issue, self.issue_issuers) != (
                self.wildcard,
                self.wildcard_issuers,
            ):
                raise ValueError("Inconsistent CAA wildcard inheritance.")
        elif self.wildcard == "absent":
            raise ValueError("Missing CAA wildcard restriction.")
        return self

    def display(self) -> str:
        """Show constraints only at the supplied owner."""
        return (
            f"CAA saved owner · issue {_label(self.issue, self.issue_issuers)} · "
            f"wildcard {_label(self.wildcard, self.wildcard_issuers)} ({self.wildcard_source}) · "
            f"iodef {', '.join(self.iodef_schemes) or 'absent'} · "
            f"unknown critical {self.unknown_critical}"
        )


DNSPolicyDetail = Annotated[CAADetail | TLSADetail, Field(discriminator="rrtype")]


def _label(control: _Control, count: int) -> str:
    if control == "issuers_listed":
        return f"{count} listed"
    return control.replace("_", " ")


def _issuer(value: bytes) -> str:
    """RFC 8659 §4.2 maps malformed issue values to empty authorizations."""
    if not value.isascii():
        return ""
    name, _, parameters = value.decode("ascii").partition(";")
    name = name.strip(" \t").lower()
    if not HOSTNAME_PATTERN.fullmatch(name):
        return ""
    if parameters.strip(" \t"):
        for parameter in parameters.split(";"):
            if not _PARAMETER.fullmatch(parameter.strip(" \t")):
                return ""
    return name


def _scheme(value: bytes) -> _Scheme:
    """RFC 8659 §4.4. Keep only the supported reporting scheme."""
    uri = urlsplit(value.decode("ascii"))
    if uri.scheme == "mailto" and "@" in uri.path:
        return "mailto"
    if uri.scheme in {"http", "https"} and uri.hostname:
        return "http" if uri.scheme == "http" else "https"
    raise ValueError("Invalid iodef scheme.")


def _control(issuers: set[str]) -> _Control:
    if not issuers:
        return "absent"
    return "issuers_listed" if issuers - {""} else "no_issuance"


def _caa(values: tuple[str, ...]) -> CAADetail:
    """RFC 8659 §§4.1-4.5. Only the high flag bit is critical. Issuers are additive."""
    issuers: dict[bytes, set[str]] = {b"issue": set(), b"issuewild": set()}
    schemes: set[_Scheme] = set()
    critical = 0
    for value in values:
        row = dns.rdata.from_text("IN", "CAA", value)
        if not isinstance(row, CAA):
            raise ValueError("Unexpected CAA data.")
        tag = row.tag.lower()
        if tag in issuers:
            issuers[tag].add(_issuer(row.value))
        elif tag == b"iodef":
            schemes.add(_scheme(row.value))
        elif row.flags & _CRITICAL:
            critical += 1
    ordinary = issuers[b"issue"]
    wildcard = issuers[b"issuewild"] or ordinary
    return CAADetail(
        issue=_control(ordinary),
        issue_issuers=len(ordinary - {""}),
        wildcard=_control(wildcard),
        wildcard_issuers=len(wildcard - {""}),
        wildcard_source="issuewild" if issuers[b"issuewild"] else "issue" if ordinary else "absent",
        iodef_schemes=tuple(sorted(schemes)),
        unknown_critical=critical,
    )


def _tlsa(value: str) -> TLSADetail:
    row = dns.rdata.from_text("IN", "TLSA", value)
    if not isinstance(row, TLSA):
        raise ValueError("Unexpected TLSA data.")
    return TLSADetail(
        usage=row.usage,
        selector=row.selector,
        matching_type=row.mtype,
        association_bytes=len(row.cert),
    )


def policy_metadata(record: DNSRecord) -> tuple[DNSPolicyDetail, ...]:
    """Expose only controlled metadata. Parser exceptions can contain the raw record."""
    if record.status != "answer":
        return ()
    try:
        if record.rrtype == "CAA":
            return (_caa(record.values),)
        if record.rrtype == "TLSA":
            return tuple(_tlsa(value) for value in record.values)
    except dns.exception.DNSException, ValueError:
        raise ValueError(f"Invalid saved {record.rrtype} record.") from None
    return ()
