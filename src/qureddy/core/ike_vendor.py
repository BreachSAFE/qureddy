# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Observed Vendor ID payload bytes → the capability a peer advertised.

The BreachSAFE catalog derives each value from the vendor-chosen string and
publishes it resolved, so this module compares bytes and never hashes. Its
`construction` field says how to compare: `md5` and `text` match the whole
value, `prefix` matches a published prefix followed by version bytes.
"""

from __future__ import annotations

import json
import string
from functools import cache
from importlib import resources
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

REGISTRY_FILENAME = "breachsafe-ike-vendor-ids.json"

#: RFC 7296 section 3.12 assigns the Vendor ID payload this type.
VENDOR_ID_PAYLOAD = 43

_PRINTABLE = frozenset(string.printable) - frozenset("\t\n\r\x0b\x0c")
#: Below this many characters a decode is a coincidence rather than a name.
_MIN_TEXT_LENGTH = 4


class VendorIdEntry(BaseModel):
    """One advertisement the catalog names, with the basis for naming it."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    id: str
    value: str
    vendor: str
    product: str
    capability: str
    construction: Literal["md5", "prefix", "text"]
    sent_by: Literal["initiator", "responder", "either"] = "either"
    source_id: str = ""
    locator: str = ""

    def matches(self, observed: str) -> bool:
        """Compare one observed payload against this entry's published value."""
        if self.construction == "prefix":
            return observed.startswith(self.value)
        return observed == self.value


class VendorIdMatch(BaseModel):
    """What one observed payload turned out to be."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    observed: str = Field(description="Lowercase hex of the payload body as received.")
    entry_id: str | None = None
    vendor: str | None = None
    product: str | None = None
    capability: str | None = None
    sent_by: str | None = None
    text: str | None = Field(
        default=None, description="The body decoded as printable ASCII, where it decodes."
    )

    @property
    def named(self) -> bool:
        """Report whether the catalog accounted for this payload."""
        return self.entry_id is not None


@cache
def vendor_id_registry() -> tuple[VendorIdEntry, ...]:
    """Load the catalog's published Vendor ID view once."""
    raw = resources.files("qureddy.data").joinpath(REGISTRY_FILENAME).read_bytes()
    return tuple(VendorIdEntry.model_validate(row) for row in json.loads(raw)["entries"])


def _as_text(body: bytes) -> str | None:
    """Decode a payload a vendor sent as a readable name, where that is what it is."""
    try:
        decoded = body.decode("ascii")
    except UnicodeDecodeError:
        return None
    trimmed = decoded.rstrip("\x00").strip()
    if len(trimmed) < _MIN_TEXT_LENGTH or not set(trimmed) <= _PRINTABLE:
        return None
    return trimmed


def identify_vendor_id(body: bytes) -> VendorIdMatch:
    """Name one Vendor ID payload, keeping the observed bytes either way.

    An unmatched payload still yields a record: the bytes are evidence that a
    peer advertised something, and a later catalog entry can name it.
    """
    observed = body.hex()
    text = _as_text(body)
    for entry in vendor_id_registry():
        if entry.matches(observed):
            return VendorIdMatch(
                observed=observed,
                entry_id=entry.id,
                vendor=entry.vendor,
                product=entry.product,
                capability=entry.capability,
                sent_by=entry.sent_by,
                text=text,
            )
    return VendorIdMatch(observed=observed, text=text)


def identify_vendor_ids(bodies: tuple[bytes, ...]) -> tuple[VendorIdMatch, ...]:
    """Name every payload in the order the peer sent them."""
    return tuple(identify_vendor_id(body) for body in bodies)


def vendors_named(matches: tuple[VendorIdMatch, ...]) -> tuple[str, ...]:
    """Return each vendor the catalog named, once, in first-seen order."""
    seen: dict[str, None] = {}
    for match in matches:
        if match.vendor is not None:
            seen.setdefault(match.vendor, None)
    return tuple(seen)
