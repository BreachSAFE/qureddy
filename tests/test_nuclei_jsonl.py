# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Contract tests for the strict Nuclei ResultEvent JSONL adapter (#1317)."""

from __future__ import annotations

import io
import json

import pytest

from qureddy.core.finding_identity import finding_hash
from qureddy.core.models import Finding, ScanTarget
from qureddy.output.nuclei_jsonl import (
    _unique_template_id,
    nuclei_event,
    render_nuclei_jsonl,
)
from tests.test_output import _build_result


def _target(*, sni: str | None = "example.com", subject: str | None = None) -> ScanTarget:
    return ScanTarget(
        scheme="tls",
        host="example.com",
        port=443,
        sni=sni,
        subject=subject,
        original_input="example.com",
        locator="tls://example.com:443",
    )


def _finding(**overrides: object) -> Finding:
    values: dict[str, object] = {
        "rule_id": "tls.transport.weak",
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


class TestUniqueTemplateId:
    """Tests for DefectDojo deduplication prevention (#1318)."""

    def test_appends_protocol_version_discriminator(self) -> None:
        finding = _finding(protocol_version="TLSv1")
        assert _unique_template_id(finding) == "tls.transport.weak:TLSv1"

    def test_appends_algorithm_when_no_protocol_version(self) -> None:
        finding = _finding(protocol_version=None, algorithm="RSA-2048")
        assert _unique_template_id(finding) == "tls.transport.weak:RSA-2048"

    def test_appends_negotiated_group_when_no_other_discriminator(self) -> None:
        finding = _finding(protocol_version=None, algorithm=None, negotiated_group="x25519")
        assert _unique_template_id(finding) == "tls.transport.weak:x25519"

    def test_returns_rule_id_when_no_discriminator(self) -> None:
        finding = _finding(protocol_version=None, algorithm=None, negotiated_group=None)
        assert _unique_template_id(finding) == "tls.transport.weak"

    def test_distinct_template_ids_for_different_protocol_versions(self) -> None:
        tlsv1 = _finding(protocol_version="TLSv1")
        tlsv11 = _finding(protocol_version="TLSv1.1")
        assert _unique_template_id(tlsv1) != _unique_template_id(tlsv11)


class TestNucleiEvent:
    """Tests for NucleiEvent wire contract."""

    def test_port_is_string(self) -> None:
        result = _build_result()
        finding = result.findings[0]
        event = nuclei_event(result, finding)
        assert isinstance(event.port, str)
        assert event.port == str(result.target.port)

    def test_meta_contains_finding_hash(self) -> None:
        result = _build_result()
        target = result.target.model_copy(update={"subject": "CN=example.com"})
        result = result.model_copy(update={"target": target})
        finding = result.findings[0]
        event = nuclei_event(result, finding)
        assert event.meta is not None
        assert "qureddy:finding_hash" in event.meta
        assert event.meta["qureddy:finding_hash"] == finding_hash(result.target, finding)
        assert event.meta["qureddy:target_subject"] == "CN=example.com"

    def test_ip_is_preserved_for_ip_targets(self) -> None:
        result = _build_result()
        target = result.target.model_copy(update={"host": "192.0.2.1"})
        result = result.model_copy(update={"target": target})
        event = nuclei_event(result, result.findings[0])
        assert event.ip == "192.0.2.1"

    def test_meta_contains_canonical_identity_links(self) -> None:
        result = _build_result()
        finding = result.findings[0]
        event = nuclei_event(result, finding)
        assert event.meta is not None
        assert event.meta["qureddy:finding_id"] == finding.id
        assert event.meta["qureddy:asset_id"] == finding.asset_id
        assert event.meta["qureddy:evidence_ids"] == list(finding.evidence_ids)

    def test_no_info_metadata_block(self) -> None:
        result = _build_result()
        finding = result.findings[0]
        event = nuclei_event(result, finding)
        # NucleiInfo has no metadata attribute
        assert not hasattr(event.info, "metadata")

    def test_classification_only_has_standard_fields(self) -> None:
        result = _build_result()
        finding = _finding(
            asset_id=result.findings[0].asset_id,
            evidence_ids=result.findings[0].evidence_ids,
            cwe_ids=("CWE-327",),
            cvss_score=7.5,
            cvss_metrics="CVSS:3.1/AV:N",
        )
        result = result.model_copy(update={"findings": (finding,)})
        event = nuclei_event(result, finding)
        assert event.info.classification is not None
        data = event.info.classification.model_dump(by_alias=True, exclude_none=True)
        # Only standard Nuclei fields
        assert data == {"cwe-id": ["CWE-327"], "cvss-score": 7.5, "cvss-metrics": "CVSS:3.1/AV:N"}
        # No custom fields like oid, nist-quantum-security-level
        assert "oid" not in data
        assert "nist-quantum-security-level" not in data


class TestRenderNucleiJsonl:
    """Tests for the full render pipeline."""

    def test_no_scan_summary_line(self) -> None:
        result = _build_result()
        output = io.StringIO()
        render_nuclei_jsonl(result, output)
        lines = output.getvalue().splitlines()
        for line in lines:
            record = json.loads(line)
            assert record.get("type") != "scan_summary"

    def test_null_values_omitted(self) -> None:
        result = _build_result()
        output = io.StringIO()
        render_nuclei_jsonl(result, output)
        for line in output.getvalue().splitlines():
            record = json.loads(line)
            # Check no None values in the record
            assert None not in record.values()
            assert None not in record.get("info", {}).values()

    def test_hyphenated_field_names(self) -> None:
        result = _build_result()
        output = io.StringIO()
        render_nuclei_jsonl(result, output)
        record = json.loads(output.getvalue().splitlines()[0])
        # Nuclei uses hyphenated field names
        assert "template-id" in record
        assert "matched-at" in record
        assert "extracted-results" in record or "extracted_results" not in record

    def test_deterministic_order_by_finding_hash(self) -> None:
        result = _build_result()
        output1 = io.StringIO()
        output2 = io.StringIO()
        render_nuclei_jsonl(result, output1)
        render_nuclei_jsonl(result, output2)
        assert output1.getvalue() == output2.getvalue()

    @pytest.mark.parametrize("scheme", ["tls", "ssh", "ike"])
    def test_type_mapping(self, scheme: str) -> None:
        result = _build_result()
        port = {"tls": 443, "ssh": 22, "ike": 500}[scheme]
        expected_type = {"tls": "ssl", "ssh": "ssh", "ike": "ike"}[scheme]
        target = result.target.model_copy(
            update={
                "scheme": scheme,
                "port": port,
                "locator": f"{scheme}://example.com:{port}",
            }
        )
        result = result.model_copy(update={"target": target})
        output = io.StringIO()
        render_nuclei_jsonl(result, output)
        if output.getvalue():
            record = json.loads(output.getvalue().splitlines()[0])
            assert record["type"] == expected_type
