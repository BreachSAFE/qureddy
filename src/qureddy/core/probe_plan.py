# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Immutable, offline contracts for bounded TLS probe scheduling and receipts."""

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING, Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from qureddy.core.crypto_catalog.models import (  # noqa: TC001 -- Pydantic resolves model annotations at runtime
    CatalogReceipt,
    StableId,
)

if TYPE_CHECKING:
    from qureddy.core.crypto_catalog.snapshot import CryptoCatalogSnapshot

FROZEN = ConfigDict(
    frozen=True, extra="forbid", populate_by_name=True, strict=True, revalidate_instances="always"
)
ShortBoundedText = Annotated[str, Field(min_length=1, max_length=256)]
ResponseBinding = Annotated[str, Field(min_length=1, max_length=256)]


class ProbeBackend(StrEnum):
    """Reviewed acquisition backend identities referenced by a plan."""

    OPENSSL = "openssl"
    NATIVE_SERVERHELLO_SELECTOR = "native-serverhello-selector"


class ProbeOutcome(StrEnum):
    """Terminal coverage state for one resolved registry entry."""

    OFFERED = "offered"
    NOT_OFFERED = "not_offered"
    NOT_TESTABLE = "not_testable"
    AMBIGUOUS = "ambiguous"
    NOT_ATTEMPTED = "not_attempted"


class ProbeLimits(BaseModel):
    """Finite resource limits carried by one probe plan."""

    model_config = FROZEN

    max_attempts: int = Field(gt=0, le=65536)
    per_attempt_seconds: int = Field(gt=0, le=300)
    overall_seconds: int = Field(gt=0, le=3600)
    max_response_bytes: int = Field(gt=0, le=16_777_216)
    retries: int = Field(ge=0, le=3)


class ProbeCandidate(BaseModel):
    """One exact, already-resolved registry entry and its selected backend."""

    model_config = FROZEN

    registry_entry_id: StableId
    backend: ProbeBackend


class ProbePlan(BaseModel):
    """Versioned schedule resolved against one immutable catalog receipt."""

    model_config = FROZEN

    schema_uri: Literal["https://qureddy.io/schemas/probe-plan/v1/schema.json"] = Field(
        default="https://qureddy.io/schemas/probe-plan/v1/schema.json",
        validation_alias="$schema",
        serialization_alias="$schema",
    )
    schema_version: Literal["1.0.0"] = "1.0.0"
    plan_id: StableId
    plan_version: ShortBoundedText
    profile_id: StableId
    registry: CatalogReceipt
    transport_contract: Literal["tls-ready-byte-stream"] = "tls-ready-byte-stream"
    candidates: tuple[ProbeCandidate, ...] = Field(min_length=1, max_length=65536)
    limits: ProbeLimits

    @model_validator(mode="after")
    def _candidate_ids_are_unique(self) -> ProbePlan:
        ids = tuple(candidate.registry_entry_id for candidate in self.candidates)
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate registry entry in probe plan")
        return self

    @property
    def candidate_ids(self) -> tuple[str, ...]:
        """Return the resolved candidate order as an immutable tuple."""
        return tuple(candidate.registry_entry_id for candidate in self.candidates)

    @classmethod
    def from_catalog(
        cls,
        *,
        catalog: CryptoCatalogSnapshot,
        plan_id: str,
        plan_version: str,
        profile_id: str,
        candidates: tuple[ProbeCandidate, ...],
        limits: ProbeLimits,
    ) -> ProbePlan:
        """Build and bind a plan to a compiled catalog and its receipt."""
        plan = cls(
            plan_id=plan_id,
            plan_version=plan_version,
            profile_id=profile_id,
            registry=catalog.receipt,
            candidates=candidates,
            limits=limits,
        )
        return plan.validate_against_catalog(catalog)

    def validate_against_catalog(self, catalog: CryptoCatalogSnapshot) -> ProbePlan:
        """Require the plan receipt and every candidate ID to match a catalog."""
        if self.registry != catalog.receipt:
            raise ValueError("probe plan catalog receipt does not match compiled catalog")
        unresolved = tuple(
            candidate_id
            for candidate_id in self.candidate_ids
            if candidate_id not in catalog.protocol_entries_by_id
        )
        if unresolved:
            raise ValueError(f"probe plan has unresolved registry entries: {unresolved!r}")
        return self


class ProbeAttempt(BaseModel):
    """Bounded typed facts from one attempt, without raw probe material."""

    model_config = FROZEN

    attempt_number: int = Field(ge=1, le=65536)
    backend: ProbeBackend
    offered_identifiers: tuple[ShortBoundedText, ...] = Field(min_length=1, max_length=256)
    outcome: Literal[
        ProbeOutcome.OFFERED,
        ProbeOutcome.NOT_OFFERED,
        ProbeOutcome.NOT_TESTABLE,
        ProbeOutcome.AMBIGUOUS,
    ]
    selected_value: ShortBoundedText | None = None
    response_binding: ResponseBinding | None = None
    elapsed_ms: int = Field(ge=0, le=3_600_000)
    evidence_refs: tuple[ShortBoundedText, ...] = Field(default_factory=tuple, max_length=64)

    @model_validator(mode="after")
    def _selected_value_matches_outcome(self) -> ProbeAttempt:
        if self.outcome is ProbeOutcome.OFFERED and self.selected_value is None:
            raise ValueError("offered attempt requires selected_value")
        if (
            self.outcome is ProbeOutcome.OFFERED
            and self.selected_value not in self.offered_identifiers
        ):
            raise ValueError("selected_value must be included in the ordered offer")
        if self.outcome is not ProbeOutcome.OFFERED and self.selected_value is not None:
            raise ValueError("selected_value is only valid for an offered attempt")
        return self


class ProbeCoverageEntry(BaseModel):
    """One terminal coverage state for one plan candidate."""

    model_config = FROZEN

    registry_entry_id: StableId
    state: ProbeOutcome
    attempts: tuple[ProbeAttempt, ...] = Field(default_factory=tuple, max_length=4)

    @model_validator(mode="after")
    def _state_and_attempts_are_consistent(self) -> ProbeCoverageEntry:
        if self.state is ProbeOutcome.NOT_ATTEMPTED:
            if self.attempts:
                raise ValueError(f"{self.state.value} must have zero attempts")
            return self
        if not self.attempts:
            raise ValueError(f"{self.state.value} requires an attempt")
        numbers = tuple(attempt.attempt_number for attempt in self.attempts)
        if numbers != tuple(range(1, len(numbers) + 1)):
            raise ValueError("attempt numbers must be sequential from one")
        if self.attempts[-1].outcome is not self.state:
            raise ValueError("terminal state must match the final attempt outcome")
        return self


def _validate_receipt_entries(plan: ProbePlan, entries: tuple[ProbeCoverageEntry, ...]) -> None:
    expected = plan.candidate_ids
    actual = tuple(entry.registry_entry_id for entry in entries)
    if actual != expected:
        raise ValueError("receipt requires one terminal entry for every planned candidate")


def _validate_receipt_attempt_limits(
    plan: ProbePlan, entries: tuple[ProbeCoverageEntry, ...]
) -> None:
    if any(len(entry.attempts) > plan.limits.retries + 1 for entry in entries):
        raise ValueError("receipt exceeds the plan retry limit")
    if sum(len(entry.attempts) for entry in entries) > plan.limits.max_attempts:
        raise ValueError("receipt exceeds the plan max_attempts limit")


def _validate_receipt_truncation(
    truncated: bool,
    budget_reason: str | None,
    entries: tuple[ProbeCoverageEntry, ...],
) -> None:
    has_not_attempted = any(entry.state is ProbeOutcome.NOT_ATTEMPTED for entry in entries)
    if has_not_attempted != truncated:
        raise ValueError("budget_reason and truncated must describe not_attempted coverage")
    if truncated and budget_reason is None:
        raise ValueError("truncated receipt requires budget_reason")
    if not truncated and budget_reason is not None:
        raise ValueError("budget_reason requires a truncated receipt")


def _validate_receipt_backends(plan: ProbePlan, entries: tuple[ProbeCoverageEntry, ...]) -> None:
    candidate_backends = {
        candidate.registry_entry_id: candidate.backend for candidate in plan.candidates
    }
    for entry in entries:
        if any(
            attempt.backend is not candidate_backends[entry.registry_entry_id]
            for attempt in entry.attempts
        ):
            raise ValueError("attempt backend differs from the planned candidate backend")


class ProbeReceipt(BaseModel):
    """Immutable coverage receipt bound to one resolved plan and catalog."""

    model_config = FROZEN

    plan: ProbePlan
    entries: tuple[ProbeCoverageEntry, ...] = Field(min_length=1, max_length=65536)
    truncated: bool = False
    budget_reason: ShortBoundedText | None = None

    @model_validator(mode="after")
    def _entries_match_plan(self) -> ProbeReceipt:
        _validate_receipt_entries(self.plan, self.entries)
        _validate_receipt_attempt_limits(self.plan, self.entries)
        _validate_receipt_truncation(self.truncated, self.budget_reason, self.entries)
        _validate_receipt_backends(self.plan, self.entries)
        return self

    @property
    def coverage_counts(self) -> dict[str, int]:
        """Return explicit terminal counts for every supported coverage state."""
        return {
            state.value: sum(entry.state is state for entry in self.entries)
            for state in ProbeOutcome
        }

    @property
    def attempted_count(self) -> int:
        """Return the number of planned entries with at least one attempt."""
        return sum(bool(entry.attempts) for entry in self.entries)

    @property
    def partial(self) -> bool:
        """Return whether the receipt records a bounded incomplete schedule."""
        return self.truncated or any(
            entry.state in {ProbeOutcome.NOT_TESTABLE, ProbeOutcome.AMBIGUOUS}
            for entry in self.entries
        )
