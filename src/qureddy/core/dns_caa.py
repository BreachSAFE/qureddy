# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Direct CAA RRset → issuer names and incident reporting schemes without URI or account data."""

from __future__ import annotations

import operator
import re
from typing import Literal
from urllib.parse import urlsplit

import dns.exception
import dns.rdata
from dns.rdtypes.ANY.CAA import CAA
from pydantic import BaseModel, ConfigDict, Field, field_validator

from qureddy.core.target_models import HOSTNAME_PATTERN

type _Scheme = Literal["mailto", "http", "https"]
# RFC 8659 §§4.1-4.2. Bit zero is the most significant bit. Ignore other flags.
_ISSUER_CRITICAL = 0x80
_PARAMETER = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?[ \t]*=[ \t]*[\x21-\x3a\x3c-\x7e]*"
)


class CAAProjection(BaseModel):
    """None means no such property. An empty tuple authorizes no issuer for that property."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    issue: tuple[str, ...] | None = Field(default=None, max_length=256, exclude_if=operator.is_none)
    issuewild: tuple[str, ...] | None = Field(
        default=None, max_length=256, exclude_if=operator.is_none
    )
    iodef_schemes: tuple[_Scheme, ...] = Field(default=(), max_length=3, exclude_if=operator.not_)
    malformed: bool = Field(default=False, strict=True, exclude_if=operator.not_)
    unknown_critical: bool = Field(default=False, strict=True, exclude_if=operator.not_)

    @field_validator("issue", "issuewild")
    @classmethod
    def _hosts(cls, names: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if names is None:
            return None
        if any(not HOSTNAME_PATTERN.fullmatch(name) for name in names):
            raise ValueError("expected CAA issuer domain names")
        return tuple(sorted({name.lower() for name in names}))

    @property
    def restricts_issuance(self) -> bool | None:
        """Direct non-wildcard policy only. No ancestor lookup or issuer decision is implied."""
        if self.malformed or self.unknown_critical:
            return None
        return self.issue is not None


def _issuer(value: bytes) -> str:
    """RFC 8659 §4.2. Check parameter syntax and discard every parameter value."""
    name, _, parameters = value.decode("ascii").partition(";")
    name = name.strip(" \t").lower()
    if name and not HOSTNAME_PATTERN.fullmatch(name):
        raise ValueError("invalid issuer domain")
    if parameters.strip(" \t") and any(
        not _PARAMETER.fullmatch(part.strip(" \t")) for part in parameters.split(";")
    ):
        raise ValueError("invalid issuer parameters")
    return name


def _report_scheme(value: bytes) -> _Scheme:
    """RFC 8659 §4.4. Record only the transport. Never contact a reporting endpoint."""
    if not re.fullmatch(rb"[\x21-\x7e]+", value):
        raise ValueError("invalid IODEF URI")
    uri = urlsplit(value.decode("ascii"))
    if uri.scheme == "mailto" and "@" in uri.path:
        return "mailto"
    if uri.scheme in {"http", "https"} and uri.hostname:
        return "https" if uri.scheme == "https" else "http"
    raise ValueError("invalid IODEF destination")


def _parse_record(value: str) -> CAA:
    row = dns.rdata.from_text("IN", "CAA", value)
    if not isinstance(row, CAA):
        raise ValueError("expected CAA data")
    return row


def _add_issuer(issuers: set[str], value: bytes) -> None:
    """An explicit empty issuer keeps the property present without authorizing a CA."""
    if name := _issuer(value):
        issuers.add(name)


def caa_metadata(values: tuple[str, ...]) -> CAAProjection:
    """Combine additive authorizations. Invalid issue values authorize no issuer (§4.2)."""
    issuers: dict[str, set[str]] = {}
    schemes: set[_Scheme] = set()
    malformed = unknown_critical = False
    for value in values:
        try:
            row = _parse_record(value)
            tag = row.tag.decode("ascii").lower()
            if tag in {"issue", "issuewild"}:
                _add_issuer(issuers.setdefault(tag, set()), row.value)
            elif tag == "iodef":
                schemes.add(_report_scheme(row.value))
            elif row.flags & _ISSUER_CRITICAL:
                unknown_critical = True
        except dns.exception.DNSException, ValueError, OverflowError:
            malformed = True
    return CAAProjection(
        issue=tuple(issuers["issue"]) if "issue" in issuers else None,
        issuewild=tuple(issuers["issuewild"]) if "issuewild" in issuers else None,
        iodef_schemes=tuple(sorted(schemes)),
        malformed=malformed,
        unknown_critical=unknown_critical,
    )
