# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Focused output and CBOM contracts for TLS 1.3 suite observations."""

from __future__ import annotations

import io
import json

from qureddy.core.models import (
    Evidence,
    ObservationType,
    ProbeCommand,
    ProbeResult,
    ProbeRole,
    ScanResult,
)
from qureddy.output.cbom import render_cbom
from qureddy.output.json import render_json
from qureddy.output.jsonl import render_jsonl
from qureddy.output.rich4 import render_rich4
from qureddy.output.tls13_suites import is_tls13_suite_probe, tls13_suite_rows
from tests._cbom_fixtures import _build_result


def _suite_evidence(
    evidence_id: str,
    suite: str,
    state: ObservationType,
    *,
    attempt: int = 1,
    group: str | None = "X25519",
) -> Evidence:
    result = _build_result()
    return Evidence(
        id=evidence_id,
        asset_id=result.assets[0].id,
        evidence_type="tls.negotiation",
        observation_type=state,
        source="qureddy.scanners.tls.parse",
        runtime="openssl",
        protocol_version="TLSv1.3",
        cipher_suite=suite,
        negotiated_group=group,
        probe_identity="tls13-ciphersuite",
        probe_role=ProbeRole.CIPHERSUITE_COVERAGE,
        attempt_number=attempt,
        probe_result=ProbeResult(
            command=ProbeCommand(
                executable="openssl",
                args=("s_client", "-tls1_3", "-ciphersuites", suite),
                timeout_seconds=8,
            ),
            return_code=0 if state in {ObservationType.NEGOTIATED, ObservationType.OBSERVED} else 1,
            stdout_sha256="a" * 64,
            stderr_sha256="b" * 64,
            duration_ms=12,
            attempt_number=attempt,
        ),
    )


def _result_with_suite_rows() -> ScanResult:
    result = _build_result()
    evidence = (
        _suite_evidence("suite-128", "TLS_AES_128_GCM_SHA256", ObservationType.NEGOTIATED),
        _suite_evidence("suite-256", "TLS_AES_256_GCM_SHA384", ObservationType.OBSERVED),
        _suite_evidence("suite-cha", "TLS_CHACHA20_POLY1305_SHA256", ObservationType.NOT_OFFERED),
        _suite_evidence("suite-test", "TLS_AES_128_GCM_SHA256", ObservationType.NOT_TESTABLE),
        _suite_evidence("suite-offered", "TLS_CHACHA20_POLY1305_SHA256", ObservationType.OFFERED),
    )
    finding = result.findings[0].model_copy(update={"evidence_ids": ("suite-128",)})
    return result.model_copy(update={"evidence": evidence, "findings": (finding,)})


def test_json_projects_all_suite_states_and_iana_ids() -> None:
    output = io.StringIO()
    render_json(_result_with_suite_rows(), output)

    data = json.loads(output.getvalue())
    assert "tls13_ciphersuites" not in data
    evidence = tuple(Evidence.model_validate(row) for row in data["evidence"])
    rows = tls13_suite_rows(_build_result().model_copy(update={"evidence": evidence}))
    assert [(row["name"], row["state"]) for row in rows] == [
        ("TLS_AES_128_GCM_SHA256", "accepted"),
        ("TLS_AES_128_GCM_SHA256", "not_tested"),
        ("TLS_AES_256_GCM_SHA384", "accepted"),
        ("TLS_CHACHA20_POLY1305_SHA256", "declined"),
        ("TLS_CHACHA20_POLY1305_SHA256", "offered"),
    ]
    assert rows[0]["iana_identifiers"] == ["TLS_AES_128_GCM_SHA256", "0x13,0x01"]
    assert rows[0]["probe_identity"] == "tls13-ciphersuite"
    assert rows[0]["probe_role"] == "ciphersuite_coverage"
    assert rows[0]["attempt_number"] == 1


def test_suite_projection_accepts_canonical_suite_evidence_type() -> None:
    evidence = _suite_evidence(
        "suite-canonical", "TLS_AES_128_GCM_SHA256", ObservationType.NEGOTIATED
    ).model_copy(update={"evidence_type": "tls.ciphersuite"})

    assert is_tls13_suite_probe(evidence)


def test_jsonl_projects_suite_rows_before_summary() -> None:
    output = io.StringIO()
    render_jsonl(_result_with_suite_rows(), output)
    records = [json.loads(line) for line in output.getvalue().splitlines()]

    suites = [record for record in records if record.get("type") == "tls13_ciphersuite"]
    assert len(suites) == 5
    assert records[-1]["type"] == "scan_summary"
    assert {record["state"] for record in suites} == {
        "accepted",
        "declined",
        "not_tested",
        "offered",
    }


def test_rich_projects_suite_rows() -> None:
    output = io.StringIO()
    render_rich4(_result_with_suite_rows(), output, verbosity=0)

    rendered = output.getvalue()
    assert "TLS 1.3 ciphersuites" in rendered
    assert "TLS_AES_128_GCM_SHA256" in rendered
    assert "declined" in rendered
    assert "not_tested" in rendered
    assert "tls13-ciphersuite" in rendered
    assert "ciphersuite_coverage" in rendered


def test_cbom_emits_only_accepted_suite_assets_and_remains_cyclonedx_17() -> None:
    output = io.StringIO()
    render_cbom(_result_with_suite_rows(), output)
    payload = json.loads(output.getvalue())
    protocol = next(
        item
        for item in payload["components"]
        if item.get("cryptoProperties", {}).get("assetType") == "protocol"
        and item["cryptoProperties"]["protocolProperties"].get("version") == "1.3"
    )
    suites = protocol["cryptoProperties"]["protocolProperties"]["cipherSuites"]

    assert {item["name"] for item in suites} == {
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
    }
    assert "TLS_CHACHA20_POLY1305_SHA256" not in {item["name"] for item in suites}
    assert payload["specVersion"] == "1.7"

    contexts = [
        occurrence["additionalContext"]
        for component in payload["components"]
        for occurrence in component.get("evidence", {}).get("occurrences", [])
    ]
    suite_context = next(context for context in contexts if "role=ciphersuite_coverage" in context)
    assert "role=ciphersuite_coverage" in suite_context
    assert "probe_identity=tls13-ciphersuite" in suite_context
    assert "attempt_number=1" in suite_context
