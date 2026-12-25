# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""ARC fields → sequence and signing owners → separate supplied-key outcome.

The final sealer's cv tag never sets the local verification result. No
Authentication-Results values, signature bytes or mailbox details leave the parser.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_ARC_SETS = 50  # RFC 8617 §§4.2.1, 5.2
_Owner = Annotated[
    str,
    Field(
        max_length=253,
        pattern=r"^[a-z0-9-]+(\.[a-z0-9-]+)*\._domainkey\.[a-z0-9-]+(\.[a-z0-9-]+)*$",
    ),
]
type ARCReason = Literal[
    "invalid_header",
    "invalid_set",
    "invalid_cv",
    "missing_keys",
    "unsupported_method",
    "signature_failed",
    "source_mismatch",
]


_OUTCOMES: dict[tuple[str, str], frozenset[ARCReason | None]] = {
    ("invalid", "unchecked"): frozenset({"invalid_header", "invalid_set", "invalid_cv"}),
    ("complete", "unchecked"): frozenset(
        {None, "missing_keys", "unsupported_method", "source_mismatch"}
    ),
    ("complete", "pass"): frozenset({None}),
    ("complete", "fail"): frozenset({"signature_failed"}),
}


class ARCObservation(BaseModel):
    """One message's structural ARC status and optional offline verification."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    sets: int = Field(strict=True, ge=0, le=MAX_ARC_SETS)
    structure: Literal["complete", "invalid"]
    owners: tuple[_Owner, ...] = Field(default=(), max_length=MAX_ARC_SETS + 1)
    verification: Literal["unchecked", "pass", "fail"] = "unchecked"
    reason: ARCReason | None = None

    @field_validator("owners")
    @classmethod
    def _canonical_owners(cls, owners: tuple[str, ...]) -> tuple[str, ...]:
        """Each saved TXT owner is considered once regardless of ARC field order."""
        if tuple(sorted(set(owners))) != owners:
            raise ValueError("unordered or duplicate ARC signing owner")
        return owners

    @model_validator(mode="after")
    def _consistent(self) -> ARCObservation:
        """A malformed set cannot authorize key selection or a cryptographic verdict."""
        allowed = _OUTCOMES.get((self.structure, self.verification), frozenset())
        if self.reason not in allowed:
            raise ValueError("inconsistent ARC verification status")
        if bool(self.owners) != (self.structure == "complete"):
            raise ValueError("only complete ARC structures can identify keys")
        if self.owners and not 1 <= self.sets <= MAX_ARC_SETS:
            raise ValueError("expected a nonempty ARC chain")
        return self
