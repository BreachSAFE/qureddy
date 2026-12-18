# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Namespaced identifiers preserved from observed protocol wire values."""

from __future__ import annotations

from collections.abc import Iterable

from pydantic import BaseModel, ConfigDict, Field, field_validator

FROZEN = ConfigDict(frozen=True, extra="forbid")
_CONTROL_CHARACTER_LIMIT = 32


class RegistryIdentifier(BaseModel):
    """One registry-qualified identifier carried through every projection."""

    model_config = FROZEN

    namespace: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_.-]*$")
    value: str = Field(min_length=1, max_length=256)
    case_sensitive: bool = True

    @field_validator("value")
    @classmethod
    def _value_is_safe_for_context(cls, value: str) -> str:
        """Keep identifiers safe for JSONL and CBOM key/value projections."""
        if any(
            ord(character) < _CONTROL_CHARACTER_LIMIT or character in ";=|" for character in value
        ):
            raise ValueError("identifier value contains a control or context delimiter")
        return value


def format_registry_identifiers(values: Iterable[RegistryIdentifier]) -> str:
    """Render identifiers for the versioned CBOM context grammar."""
    return "|".join(f"{item.namespace}:{item.value}" for item in values)
