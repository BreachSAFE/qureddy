# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Contract tests for source-neutral collectors and tool adapters."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from qureddy.core.contracts import (
    Capability,
    CollectionFailure,
    CollectionFailureKind,
    CollectionResult,
    ScanSource,
    SourceKind,
    ToolPolicy,
)


def test_source_and_tool_contract_are_protocol_neutral() -> None:
    source = ScanSource(kind=SourceKind.CERTIFICATE, locator="leaf.pem")
    assert source.kind is SourceKind.CERTIFICATE
    assert {policy.value for policy in ToolPolicy} == {
        "auto",
        "ike-scan",
        "native",
        "openssl",
        "ssh-audit",
    }
    assert Capability.X509_CERTIFICATE.value == "x509.certificate"


def test_partial_failure_is_typed_and_not_success() -> None:
    result = CollectionResult(
        collector="ssh-audit",
        collector_version="3.0",
        failure=CollectionFailure(
            kind=CollectionFailureKind.UNAVAILABLE,
            message="binary not installed",
        ),
    )
    assert result.failure is not None
    assert result.failure.kind is CollectionFailureKind.UNAVAILABLE
    assert result.scan_result is None


def test_success_collection_rejects_duplicate_compatibility_fields() -> None:
    canonical = SimpleNamespace(
        evidence=("canonical-evidence",),
        findings=("canonical-finding",),
        scan=SimpleNamespace(provenance="canonical-provenance"),
    )

    with pytest.raises(TypeError, match="unexpected keyword argument 'evidence'"):
        CollectionResult(
            collector="native",
            collector_version="1",
            evidence=("different-evidence",),
            findings=canonical.findings,
            provenance=canonical.scan.provenance,
            scan_result=canonical,
        )


def test_success_collection_has_only_one_authoritative_payload() -> None:
    canonical = SimpleNamespace(
        evidence=("canonical-evidence",),
        findings=("canonical-finding",),
        scan=SimpleNamespace(provenance="canonical-provenance"),
    )
    collected = CollectionResult(
        collector="native",
        collector_version="1",
        scan_result=canonical,
    )

    assert collected.authoritative_result is canonical
    assert not hasattr(collected, "evidence")
    assert not hasattr(collected, "findings")
    assert not hasattr(collected, "provenance")


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"scan_result": object(), "artifact_cbom": b"cbom"},
        {
            "scan_result": object(),
            "failure": CollectionFailure(kind=CollectionFailureKind.EXECUTION, message="failed"),
        },
        {
            "artifact_cbom": b"cbom",
            "failure": CollectionFailure(kind=CollectionFailureKind.EXECUTION, message="failed"),
        },
    ],
)
def test_collection_result_rejects_zero_or_multiple_outcomes(
    kwargs: dict[str, object],
) -> None:
    with pytest.raises(ValueError, match="exactly one"):
        CollectionResult(collector="test", collector_version="1", **kwargs)
