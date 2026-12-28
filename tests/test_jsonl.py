# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Contract tests for the line-oriented finding projection."""

from __future__ import annotations

import io
import json

import pytest

from qureddy.core.finding_identity import finding_hash
from qureddy.core.models import Finding, ScanTarget
from qureddy.output.jsonl import render_jsonl
from qureddy.scanners.common.posture import build_scan_summary
from tests.test_output import _build_result


def _target(*, sni: str | None = "example.com") -> ScanTarget:
    return ScanTarget(
        scheme="tls",
        host="Example.COM",
        port=443,
        sni=sni,
        original_input="example.com",
        locator="tls://Example.COM:443",
    )


def _finding(**overrides: object) -> Finding:
    values: dict[str, object] = {
        "rule_id": "tls-weak-cipher",
        "id": "finding-1",
        "asset_id": "asset-1",
        "evidence_ids": ("evidence-1",),
        "title": "Weak cipher",
        "description": "A weak cipher was negotiated.",
        "severity": "high",
        "finding_type": "cipher",
        "protocol": "tls",
        "protocol_version": "TLSv1.2",
        "algorithm": "AES-128-CBC",
        "readiness": "classically_weak",
        "confidence": "high",
    }
    values.update(overrides)
    return Finding(**values)


def test_finding_hash_is_stable_and_semantic() -> None:
    target = _target()
    finding = _finding()
    assert finding_hash(target, finding) == finding_hash(target, finding)
    assert finding_hash(target, finding) != finding_hash(
        target, finding.model_copy(update={"asset_id": "other-asset"})
    )
    assert finding_hash(target, finding) != finding_hash(
        target, _finding(protocol_version="TLSv1.3")
    )


def test_jsonl_ends_with_canonical_scan_summary() -> None:
    result = _build_result()
    output = io.StringIO()
    render_jsonl(result, output)
    lines = [json.loads(line) for line in output.getvalue().splitlines()]
    assert lines[-1]["type"] == "scan_summary"
    assert lines[-1]["target"] == result.target.locator
    assert lines[-1]["finding_count"] == len(result.findings)
    assert lines[-1]["nist_quantum_security_levels"] is None
    assert lines[-1]["nist_quantum_security_level_max"] is None


def test_jsonl_summary_emits_all_nist_categories() -> None:
    result = _build_result()
    result = result.model_copy(
        update={"summary": result.summary.model_copy(update={"nist_quantum_security_levels": (3,)})}
    )
    output = io.StringIO()
    render_jsonl(result, output)
    summary = json.loads(output.getvalue().splitlines()[-1])
    assert summary["nist_quantum_security_levels"] == [3]


def test_jsonl_finding_carries_cwe_classification() -> None:
    result = _build_result()
    finding = _finding(
        rule_id="tls.transport.weak",
        asset_id=result.findings[0].asset_id,
        evidence_ids=result.findings[0].evidence_ids,
    )
    result = result.model_copy(update={"findings": (finding,)})

    output = io.StringIO()
    render_jsonl(result, output)
    record = json.loads(output.getvalue().splitlines()[0])

    assert record["info"]["classification"]["cwe-id"] == ["CWE-327"]
    assert record["info"]["metadata"]["cwe_ids"] == ["CWE-327"]


def test_jsonl_finding_carries_canonical_identity_links() -> None:
    result = _build_result()
    output = io.StringIO()
    render_jsonl(result, output)
    record = json.loads(output.getvalue().splitlines()[0])
    metadata = record["info"]["metadata"]
    finding = next(item for item in result.findings if item.id == metadata["finding_id"])
    assert metadata["asset_id"] == finding.asset_id
    assert metadata["evidence_ids"] == list(finding.evidence_ids)


@pytest.mark.parametrize("scheme", ["tls", "ssh", "ike"])
@pytest.mark.parametrize("status", ["completed", "no_response", "rejected"])
def test_jsonl_summary_preserves_canonical_scan_status(scheme: str, status: str) -> None:
    """Keep lifecycle state lossless across every protocol projection (#723)."""
    result = _build_result()
    port = {"tls": 443, "ssh": 22, "ike": 500}[scheme]
    target = result.target.model_copy(
        update={
            "scheme": scheme,
            "port": port,
            "locator": f"{scheme}://example.com:{port}",
        }
    )
    result = result.model_copy(
        update={
            "scan": result.scan.model_copy(update={"status": status}),
            "target": target,
        }
    )
    output = io.StringIO()

    render_jsonl(result, output)

    summary = json.loads(output.getvalue().splitlines()[-1])
    assert summary["status"] == result.scan.status


def test_jsonl_uses_the_canonical_interpretation_and_evidence_links() -> None:
    result = _build_result()
    summary = build_scan_summary(
        result.target, list(result.findings), list(result.evidence), None, protocol="tls"
    )
    interpretation = summary.interpretation
    assert interpretation is not None
    output = io.StringIO()
    render_jsonl(result.model_copy(update={"summary": summary}), output)
    record = json.loads(output.getvalue().splitlines()[-1])["interpretation"]
    assert record["effective"] == interpretation.effective.value
    assert record["headline"] == interpretation.headline
    assert record["recommended_action"] == interpretation.recommended_action
    assert record["evidence_refs"] == list(interpretation.evidence_refs)
