# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Offline contracts for bounded TLS probe plans and coverage receipts."""

from __future__ import annotations

from datetime import date

import pytest
from pydantic import ValidationError

from qureddy.core.crypto_catalog import (
    AlgorithmFacts,
    AlgorithmSpec,
    AlgorithmUse,
    CatalogDefinition,
    ComponentRole,
    CryptoPrimitive,
    EntryKind,
    Identifier,
    Protocol,
    ProtocolEntry,
    SourceRecord,
    SourceRef,
    compile_catalog,
)
from qureddy.core.probe_plan import (
    ProbeAttempt,
    ProbeBackend,
    ProbeCandidate,
    ProbeCoverageEntry,
    ProbeLimits,
    ProbeOutcome,
    ProbePlan,
    ProbeReceipt,
)

_DIGEST = "0" * 64


def _catalog():
    definition = CatalogDefinition(
        schema_uri="https://breachsafe.io/schemas/breachsafe-crypto-registry.v1.schema.json",
        schema_version="1",
        nist_records={},
        registry_id="breachsafe.fixture",
        registry_version="fixture-1",
        sources=(
            SourceRecord(
                id="source.fixture",
                verified=True,
                kind="test-vector",
                title="Probe plan fixture",
                uri="https://example.invalid/probe-plan",
                release="1",
                retrieved=date(2026, 9, 2),
                sha256=_DIGEST,
                license="PolyForm-Noncommercial-1.0.0",
            ),
        ),
        algorithms=(
            AlgorithmSpec(
                id="aes-128-gcm",
                name="AES-128-GCM",
                identifiers=(Identifier(namespace="standard-name", value="AES-128-GCM"),),
                facts=AlgorithmFacts(primitive=CryptoPrimitive.AE),
                fact_source_refs=({"source_id": "source.fixture", "locator": "fixture-1"},),
            ),
        ),
        protocol_entries=(
            ProtocolEntry(
                source_refs=(SourceRef(source_id="source.fixture", locator="fixture-1"),),
                id="tls.aes-128-gcm",
                protocol=Protocol.TLS,
                kind=EntryKind.CIPHER_SUITE,
                identifiers=(Identifier(namespace="iana-tls", value="TLS_AES_128_GCM_SHA256"),),
                algorithms=(
                    AlgorithmUse(
                        role=ComponentRole.CONFIDENTIALITY,
                        algorithm_id="aes-128-gcm",
                    ),
                ),
            ),
        ),
    )
    return compile_catalog(definition)


def _catalog_receipt():
    return _catalog().receipt


def _plan() -> ProbePlan:
    return ProbePlan.from_catalog(
        catalog=_catalog(),
        plan_id="tls.fixture",
        plan_version="2026.09.0",
        profile_id="fixture",
        candidates=(
            ProbeCandidate(
                registry_entry_id="tls.aes-128-gcm",
                backend=ProbeBackend.OPENSSL,
            ),
        ),
        limits=ProbeLimits(
            max_attempts=2,
            per_attempt_seconds=5,
            overall_seconds=10,
            max_response_bytes=1024,
            retries=1,
        ),
    )


def _attempt(outcome: ProbeOutcome = ProbeOutcome.OFFERED) -> ProbeAttempt:
    return ProbeAttempt(
        attempt_number=1,
        backend=ProbeBackend.OPENSSL,
        offered_identifiers=("TLS_AES_128_GCM_SHA256",),
        outcome=outcome,
        selected_value="TLS_AES_128_GCM_SHA256" if outcome is ProbeOutcome.OFFERED else None,
        response_binding="fixture-response-1",
        elapsed_ms=12,
        evidence_refs=("evidence.fixture.1",),
    )


def test_plan_consumes_catalog_receipt_and_is_immutable() -> None:
    plan = _plan()

    assert plan.registry.registry_id == "breachsafe.fixture"
    assert plan.candidate_ids == ("tls.aes-128-gcm",)
    assert plan.transport_contract == "tls-ready-byte-stream"
    assert plan.model_dump(by_alias=True)["$schema"].endswith("probe-plan/v1/schema.json")
    assert ProbePlan.model_validate(plan.model_dump(by_alias=True)) == plan
    assert ProbePlan.model_validate_json(plan.model_dump_json(by_alias=True)) == plan
    with pytest.raises(ValidationError, match="frozen_instance"):
        plan.plan_id = "changed"  # type: ignore[misc]


def test_plan_factory_rejects_unresolved_or_mismatched_catalogs() -> None:
    catalog = _catalog()
    base = _plan()
    unknown = ProbeCandidate(registry_entry_id="tls.unknown", backend=ProbeBackend.OPENSSL)

    with pytest.raises(ValueError, match="unresolved registry entries"):
        base.model_copy(update={"candidates": (unknown,)}).validate_against_catalog(catalog)

    mismatched = base.model_copy(
        update={"registry": base.registry.model_copy(update={"registry_version": "other"})}
    )
    with pytest.raises(ValueError, match="does not match compiled catalog"):
        mismatched.validate_against_catalog(catalog)
    with pytest.raises(ValueError, match="unresolved registry entries"):
        ProbePlan.from_catalog(
            catalog=catalog,
            plan_id="tls.fixture",
            plan_version="2026.09.0",
            profile_id="fixture",
            candidates=(unknown,),
            limits=base.limits,
        )


def test_plan_rejects_duplicate_candidates_unknown_fields_and_invalid_bounds() -> None:
    plan = _plan()
    candidate = plan.candidates[0]

    duplicate_data = plan.model_dump(exclude={"candidate_ids"})
    duplicate_data["candidates"] = (candidate.model_dump(), candidate.model_dump())
    with pytest.raises(ValidationError, match="duplicate registry entry"):
        ProbePlan.model_validate(duplicate_data)
    with pytest.raises(ValidationError, match="extra_forbidden"):
        ProbePlan.model_validate({**plan.model_dump(), "raw_output": "forbidden"})
    with pytest.raises(ValidationError, match="greater_than"):
        ProbeLimits(
            max_attempts=0,
            per_attempt_seconds=5,
            overall_seconds=10,
            max_response_bytes=1024,
            retries=0,
        )


def test_receipt_requires_terminal_coverage_for_every_planned_candidate() -> None:
    plan = _plan()
    receipt = ProbeReceipt(
        plan=plan,
        entries=(
            ProbeCoverageEntry(
                registry_entry_id="tls.aes-128-gcm",
                state=ProbeOutcome.OFFERED,
                attempts=(_attempt(),),
            ),
        ),
    )

    assert receipt.coverage_counts == {
        "offered": 1,
        "not_offered": 0,
        "not_testable": 0,
        "ambiguous": 0,
        "not_attempted": 0,
    }
    assert receipt.attempted_count == 1
    assert receipt.partial is False
    assert receipt.plan.registry == plan.registry
    assert ProbeReceipt.model_validate(receipt.model_dump()) == receipt
    assert ProbeReceipt.model_validate_json(receipt.model_dump_json()) == receipt

    with pytest.raises(ValidationError, match="one terminal entry"):
        ProbeReceipt(
            plan=plan,
            entries=(
                ProbeCoverageEntry(
                    registry_entry_id="tls.unknown",
                    state=ProbeOutcome.NOT_ATTEMPTED,
                ),
            ),
        )


def test_receipt_makes_budget_and_unavailable_boundaries_explicit() -> None:
    plan = _plan()
    not_attempted = ProbeCoverageEntry(
        registry_entry_id="tls.aes-128-gcm",
        state=ProbeOutcome.NOT_ATTEMPTED,
    )

    with pytest.raises(ValidationError, match="must have zero attempts"):
        ProbeCoverageEntry(
            registry_entry_id="tls.aes-128-gcm",
            state=ProbeOutcome.NOT_ATTEMPTED,
            attempts=(_attempt(ProbeOutcome.NOT_OFFERED),),
        )

    with pytest.raises(ValidationError, match="budget_reason"):
        ProbeReceipt(plan=plan, entries=(not_attempted,))
    with pytest.raises(ValidationError, match="requires budget_reason"):
        ProbeReceipt(plan=plan, entries=(not_attempted,), truncated=True)
    partial = ProbeReceipt(
        plan=plan,
        entries=(not_attempted,),
        truncated=True,
        budget_reason="max_attempts",
    )
    assert partial.partial is True
    assert partial.coverage_counts["not_attempted"] == 1

    local_failure = ProbeCoverageEntry(
        registry_entry_id="tls.aes-128-gcm",
        state=ProbeOutcome.NOT_TESTABLE,
        attempts=(_attempt(ProbeOutcome.NOT_TESTABLE),),
    )
    assert local_failure.attempts[0].outcome is ProbeOutcome.NOT_TESTABLE
    local_receipt = ProbeReceipt(plan=plan, entries=(local_failure,))
    assert local_receipt.partial is True
    assert local_receipt.attempted_count == 1
    with pytest.raises(ValidationError, match="selected_value"):
        ProbeCoverageEntry(
            registry_entry_id="tls.aes-128-gcm",
            state=ProbeOutcome.OFFERED,
            attempts=(_attempt().model_copy(update={"selected_value": None}),),
        )


def test_receipt_rejects_inconsistent_attempt_facts_and_retry_budget() -> None:
    plan = _plan()
    offered = _attempt()

    with pytest.raises(ValidationError, match="selected_value is only valid"):
        ProbeAttempt.model_validate(
            {
                **offered.model_dump(),
                "outcome": ProbeOutcome.NOT_OFFERED,
                "selected_value": "unexpected",
            }
        )
    with pytest.raises(ValidationError, match="requires an attempt"):
        ProbeCoverageEntry(registry_entry_id="tls.aes-128-gcm", state=ProbeOutcome.OFFERED)
    with pytest.raises(ValidationError, match="sequential"):
        ProbeCoverageEntry(
            registry_entry_id="tls.aes-128-gcm",
            state=ProbeOutcome.OFFERED,
            attempts=(offered.model_copy(update={"attempt_number": 2}),),
        )
    with pytest.raises(ValidationError, match="terminal state"):
        ProbeCoverageEntry(
            registry_entry_id="tls.aes-128-gcm",
            state=ProbeOutcome.OFFERED,
            attempts=(
                offered.model_copy(
                    update={"outcome": ProbeOutcome.NOT_OFFERED, "selected_value": None}
                ),
            ),
        )

    second = offered.model_copy(update={"attempt_number": 2})
    limited_plan = plan.model_copy(
        update={
            "limits": ProbeLimits(
                max_attempts=2,
                per_attempt_seconds=5,
                overall_seconds=10,
                max_response_bytes=1024,
                retries=0,
            )
        }
    )
    with pytest.raises(ValidationError, match="retry limit"):
        ProbeReceipt(
            plan=limited_plan,
            entries=(
                ProbeCoverageEntry(
                    registry_entry_id="tls.aes-128-gcm",
                    state=ProbeOutcome.OFFERED,
                    attempts=(offered, second),
                ),
            ),
        )

    max_attempt_plan = plan.model_copy(
        update={
            "limits": ProbeLimits(
                max_attempts=1,
                per_attempt_seconds=5,
                overall_seconds=10,
                max_response_bytes=1024,
                retries=2,
            )
        }
    )
    with pytest.raises(ValidationError, match="max_attempts limit"):
        ProbeReceipt(
            plan=max_attempt_plan,
            entries=(
                ProbeCoverageEntry(
                    registry_entry_id="tls.aes-128-gcm",
                    state=ProbeOutcome.OFFERED,
                    attempts=(offered, second),
                ),
            ),
        )

    with pytest.raises(ValidationError, match="truncated receipt"):
        ProbeReceipt(
            plan=plan,
            entries=(
                ProbeCoverageEntry(
                    registry_entry_id="tls.aes-128-gcm",
                    state=ProbeOutcome.OFFERED,
                    attempts=(offered,),
                ),
            ),
            budget_reason="unexpected",
        )
    mismatched_backend = offered.model_copy(
        update={"backend": ProbeBackend.NATIVE_SERVERHELLO_SELECTOR}
    )
    with pytest.raises(ValidationError, match="backend differs"):
        ProbeReceipt(
            plan=plan,
            entries=(
                ProbeCoverageEntry(
                    registry_entry_id="tls.aes-128-gcm",
                    state=ProbeOutcome.OFFERED,
                    attempts=(mismatched_backend,),
                ),
            ),
        )


def test_plan_rejects_unoffered_selection_and_invalid_schema() -> None:
    with pytest.raises(ValidationError, match="ordered offer"):
        ProbeAttempt.model_validate({**_attempt().model_dump(), "selected_value": "other"})
    with pytest.raises(ValidationError, match="literal_error"):
        ProbePlan.model_validate({**_plan().model_dump(), "schema_uri": "unrecognized"})
    with pytest.raises(ValidationError, match="int_type"):
        ProbeLimits.model_validate({**_plan().limits.model_dump(), "max_attempts": True})
