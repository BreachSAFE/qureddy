# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Select a cited NIST phase for one identity, operation and observation date."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from collections.abc import Mapping
    from datetime import date

    from qureddy.core.crypto_catalog.guidance import (
        NistPhase,
        NistRecord,
        NistReference,
        NistStatus,
    )


@dataclass(frozen=True, slots=True)
class UsageDecision:
    """A phase describes published guidance. Conditions remain evidence obligations."""

    resolution: Literal[
        "resolved",
        "unmapped",
        "no-applicable-rule",
        "insufficient-parameters",
        "ambiguous",
        "outside-timeline",
    ]
    rules: tuple[NistStatus, ...] = ()
    phase: NistPhase | None = None
    missing: tuple[str, ...] = ()
    conditions: tuple[str, ...] = ()


def _match(rule: NistStatus, known: Mapping[str, str | int]) -> set[str] | None:
    """Return missing inputs. A failed constraint rules the row out entirely."""
    missing: set[str] = set()
    if rule.parameters is None:
        return missing
    for key, constraint in rule.parameters.model_dump(exclude_unset=True).items():
        value = known.get(key)
        if value is None:
            missing.add(key)
        elif isinstance(constraint, tuple):
            if value not in constraint:
                return None
        elif not isinstance(value, int) or (
            ("gte" in constraint and value < constraint["gte"])
            or ("lt" in constraint and value >= constraint["lt"])
        ):
            return None
    return missing


def _known_parameters(
    ref: NistReference,
    use: str,
    selected: tuple[NistStatus, ...],
    parameters: Mapping[str, str | int],
) -> dict[str, str | int]:
    known = ref.parameters.model_dump(exclude_none=True)
    allowed = {k for rule in selected if rule.parameters for k in rule.parameters.model_fields_set}
    for key, value in parameters.items():
        if key in known and known[key] != value:
            raise ValueError(f"{key} conflicts with the catalog identity")
        if key not in allowed and key not in known:
            raise ValueError(f"Unexpected parameter for {ref.record_id}/{use}: {key}")
        if key in {"modulus_bits", "p_bits", "key_strength", "key_bits"}:
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"Expected a positive integer for {key}")
        elif not isinstance(value, str) or not value:
            raise ValueError(f"Expected a name for {key}")
        known[key] = value
    return known


def evaluate_usage(
    record: NistRecord,
    ref: NistReference,
    use: str,
    as_of: date,
    parameters: Mapping[str, str | int],
) -> UsageDecision:
    """Combine measured parameters with the binding, preserving inclusive date bounds."""
    selected = tuple(record.status[i] for i in ref.status_indices if use in record.status[i].uses)
    known = _known_parameters(ref, use, selected, parameters)
    missing: set[str] = set()
    candidates = []
    for rule in selected:
        absent = _match(rule, known)
        if absent is not None:
            candidates.append(rule)
            missing.update(absent)
    rules = tuple(candidates)
    conditions = tuple(c.text for c in record.conditions)
    if not rules:
        return UsageDecision("no-applicable-rule", conditions=conditions)
    if missing:
        return UsageDecision(
            "insufficient-parameters", rules, missing=tuple(sorted(missing)), conditions=conditions
        )
    if len(rules) != 1:
        return UsageDecision("ambiguous", rules, conditions=conditions)
    conditions += tuple(c.text for c in rules[0].conditions)
    phases = [
        phase
        for phase in rules[0].timeline
        if (phase.from_date is None or phase.from_date <= as_of)
        and (phase.until is None or as_of <= phase.until)
    ]
    if not phases:
        return UsageDecision("outside-timeline", rules, conditions=conditions)
    if len(phases) > 1:
        return UsageDecision("ambiguous", rules, conditions=conditions)
    return UsageDecision("resolved", rules, phase=phases[0], conditions=conditions)
