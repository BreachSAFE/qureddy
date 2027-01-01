# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Read the operation-specific guidance in a published catalog.

    algorithm → NistReference → NistRecord → status[index] → uses + timeline + citations

The publisher selects compatible rules. Conditions left open by an identifier
(such as key strength) remain on the rule for the caller to inspect.
"""

from __future__ import annotations

from datetime import date
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator


class _Guidance(BaseModel):
    """Keep nested publisher data immutable inside a compiled snapshot."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class _Parameters(_Guidance):
    """Observed values from the identifier used during translation."""

    parameter_set: str | None = None
    curve: str | None = None
    hash: str | None = None
    block_cipher: str | None = None
    domain_parameters: str | None = None
    p_bits: StrictInt | None = None
    key_bits: StrictInt | None = None


class NistReference(_Guidance):
    """Zero-based positions in the referenced record's ordered status array."""

    record_id: str
    parameters: _Parameters
    status_indices: tuple[Annotated[StrictInt, Field(ge=0)], ...] = Field(min_length=1)


class _Locator(_Guidance):
    section: str | None = None
    table: str | None = None
    anchor: str | None = None
    footnote: str | None = None
    printed_page: str | None = None
    pdf_page: StrictInt | None = None


class _Citation(_Guidance):
    source: str
    locator: _Locator | None = None
    quote: str


class _Related(_Guidance):
    source: str
    locator: _Locator | None = None
    note: str | None = None


class _Condition(_Guidance):
    type: Literal["legacy-provenance", "conformance", "usage-limit", "recommendation", "note"]
    text: str
    source: str | None = None
    locator: _Locator | None = None


class _Interval(_Guidance):
    gte: StrictInt | None = None
    lt: StrictInt | None = None


class _Constraints(_Guidance):
    """A missing key size can leave multiple conditional rules in scope."""

    curve: tuple[str, ...] = ()
    hash: tuple[str, ...] = ()
    domain_parameters: tuple[str, ...] = ()
    block_cipher: tuple[str, ...] = ()
    p_bits: _Interval | None = None
    key_strength: _Interval | None = None
    modulus_bits: _Interval | None = None


class _Strength(_Guidance):
    min: StrictInt | None = None
    max: StrictInt


class NistPhase(_Guidance):
    """Inclusive bounds from the publisher, with open ends where omitted."""

    status: Literal["acceptable", "deprecated", "legacy-use", "disallowed"]
    from_date: date | None = Field(default=None, alias="from")
    until: date | None = None

    @model_validator(mode="after")
    def _ordered(self) -> NistPhase:
        if self.from_date and self.until and self.from_date > self.until:
            raise ValueError("Reversed NIST status interval")
        return self


class NistStatus(_Guidance):
    """One cited rule. Preserve the timeline, conditions and usage constraints."""

    uses: tuple[str, ...] = Field(min_length=1)
    timeline: tuple[NistPhase, ...] = Field(min_length=1)
    sources: tuple[_Citation, ...] = Field(min_length=1)
    parameters: _Constraints | None = None
    conditions: tuple[_Condition, ...] = ()


class NistRecord(_Guidance):
    """NIST family guidance shared across exact algorithm identities."""

    name: str
    family: str
    function: str
    quantum_vulnerable: StrictBool
    specified_in: tuple[str, ...]
    status: tuple[NistStatus, ...] = Field(min_length=1)
    conditions: tuple[_Condition, ...] = ()
    notes: str | None = None
    aliases: tuple[str, ...] = ()
    related: tuple[_Related, ...] = ()
    security_strength: _Strength | None = None
