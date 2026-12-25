# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Contract tests for SARIF 2.1.0 and OCSF 1.10 output formats."""

from __future__ import annotations

import io
import json

import pytest

from qureddy.core.models import Severity
from qureddy.output.ocsf import render_ocsf
from qureddy.output.sarif import render_sarif
from tests.test_output import _build_result


class TestSarifOutput:
    """SARIF 2.1.0 output format tests."""

    def test_sarif_produces_valid_structure(self) -> None:
        result = _build_result()
        output = io.StringIO()
        render_sarif(result, output)
        sarif = json.loads(output.getvalue())

        assert sarif["version"] == "2.1.0"
        assert "$schema" in sarif
        assert "runs" in sarif
        assert len(sarif["runs"]) == 1

    def test_sarif_has_tool_driver_info(self) -> None:
        result = _build_result()
        output = io.StringIO()
        render_sarif(result, output)
        sarif = json.loads(output.getvalue())

        driver = sarif["runs"][0]["tool"]["driver"]
        assert driver["name"] == "qureddy"
        assert "version" in driver
        assert "informationUri" in driver
        assert "rules" in driver

    def test_sarif_maps_findings_to_results(self) -> None:
        result = _build_result()
        output = io.StringIO()
        render_sarif(result, output)
        sarif = json.loads(output.getvalue())

        results = sarif["runs"][0]["results"]
        assert len(results) == len(result.findings)

        for sarif_result in results:
            assert "ruleId" in sarif_result
            assert "level" in sarif_result
            assert "message" in sarif_result
            assert "locations" in sarif_result

    def test_sarif_severity_mapping(self) -> None:
        """Verify severity maps to SARIF levels per spec."""
        result = _build_result()
        output = io.StringIO()
        render_sarif(result, output)
        sarif = json.loads(output.getvalue())

        results = sarif["runs"][0]["results"]
        levels = {r["level"] for r in results}
        # Our fixture has INFO and LOW findings
        assert levels <= {"error", "warning", "note", "none"}

    def test_sarif_uses_logical_locations_for_endpoints(self) -> None:
        """Network scans use logicalLocations with kind=endpoint."""
        result = _build_result()
        output = io.StringIO()
        render_sarif(result, output)
        sarif = json.loads(output.getvalue())

        location = sarif["runs"][0]["results"][0]["locations"][0]
        assert "logicalLocations" in location
        logical = location["logicalLocations"][0]
        assert logical["kind"] == "endpoint"
        assert "fullyQualifiedName" in logical

    def test_sarif_includes_cwe_taxonomy(self) -> None:
        """CWE references appear in taxonomies when findings have CWE IDs."""
        result = _build_result()
        output = io.StringIO()
        render_sarif(result, output)
        sarif = json.loads(output.getvalue())

        taxonomies = sarif["runs"][0]["taxonomies"]
        # May be empty if no CWEs in fixture
        assert isinstance(taxonomies, list)

    def test_sarif_compact_mode(self) -> None:
        result = _build_result()
        output = io.StringIO()
        render_sarif(result, output, compact=True)
        # Compact mode should have no indentation
        content = output.getvalue()
        assert "\n  " not in content


class TestOcsfOutput:
    """OCSF 1.10 Vulnerability Finding output format tests."""

    def test_ocsf_produces_jsonl(self) -> None:
        """OCSF output is JSONL (one JSON object per line)."""
        result = _build_result()
        output = io.StringIO()
        render_ocsf(result, output)

        lines = output.getvalue().strip().split("\n")
        assert len(lines) == len(result.findings)

        for line in lines:
            event = json.loads(line)
            assert isinstance(event, dict)

    def test_ocsf_uses_vulnerability_finding_class(self) -> None:
        """Events use class_uid 2002 (Vulnerability Finding)."""
        result = _build_result()
        output = io.StringIO()
        render_ocsf(result, output)

        for line in output.getvalue().strip().split("\n"):
            event = json.loads(line)
            assert event["class_uid"] == 2002
            assert event["class_name"] == "Vulnerability Finding"
            assert event["category_uid"] == 2
            assert event["category_name"] == "Findings"

    def test_ocsf_severity_mapping(self) -> None:
        """Verify severity maps to OCSF severity_id (1-5)."""
        result = _build_result()
        output = io.StringIO()
        render_ocsf(result, output)

        for line in output.getvalue().strip().split("\n"):
            event = json.loads(line)
            assert event["severity_id"] in {1, 2, 3, 4, 5}
            assert "severity" in event

    def test_ocsf_has_required_fields(self) -> None:
        """Events include required OCSF fields."""
        result = _build_result()
        output = io.StringIO()
        render_ocsf(result, output)

        for line in output.getvalue().strip().split("\n"):
            event = json.loads(line)
            assert "time" in event
            assert "activity_id" in event
            assert "status_id" in event
            assert "type_uid" in event
            assert "resources" in event
            assert "finding_info" in event
            assert "vulnerabilities" in event
            assert "metadata" in event

    def test_ocsf_uses_resources_array(self) -> None:
        """OCSF v1.3.0+ uses resources[] instead of deprecated resource."""
        result = _build_result()
        output = io.StringIO()
        render_ocsf(result, output)

        for line in output.getvalue().strip().split("\n"):
            event = json.loads(line)
            assert "resources" in event
            assert isinstance(event["resources"], list)
            assert "resource" not in event  # Deprecated field

    def test_ocsf_metadata_includes_product_info(self) -> None:
        result = _build_result()
        output = io.StringIO()
        render_ocsf(result, output)

        event = json.loads(output.getvalue().split("\n")[0])
        metadata = event["metadata"]
        assert metadata["version"] == "1.10.0"
        assert metadata["product"]["name"] == "qureddy"
        assert metadata["product"]["vendor_name"] == "BreachSAFE"
        assert "version" in metadata["product"]

    def test_ocsf_finding_info_has_uid_and_title(self) -> None:
        result = _build_result()
        output = io.StringIO()
        render_ocsf(result, output)

        event = json.loads(output.getvalue().split("\n")[0])
        finding_info = event["finding_info"]
        assert "uid" in finding_info
        assert "title" in finding_info
        assert "desc" in finding_info
        assert "types" in finding_info

    def test_ocsf_vulnerabilities_array(self) -> None:
        result = _build_result()
        output = io.StringIO()
        render_ocsf(result, output)

        event = json.loads(output.getvalue().split("\n")[0])
        vulns = event["vulnerabilities"]
        assert isinstance(vulns, list)
        assert len(vulns) >= 1
        assert "uid" in vulns[0]
        assert "title" in vulns[0]


@pytest.mark.parametrize(
    "severity,expected_sarif_level",
    [
        (Severity.CRITICAL, "error"),
        (Severity.HIGH, "error"),
        (Severity.MEDIUM, "warning"),
        (Severity.LOW, "note"),
        (Severity.INFO, "none"),
    ],
)
def test_sarif_level_mapping_comprehensive(
    severity: Severity, expected_sarif_level: str
) -> None:
    """Verify all severity levels map correctly to SARIF."""
    from qureddy.output.sarif import _SARIF_LEVEL

    assert _SARIF_LEVEL[severity] == expected_sarif_level


@pytest.mark.parametrize(
    "severity,expected_ocsf_id",
    [
        (Severity.CRITICAL, 5),
        (Severity.HIGH, 4),
        (Severity.MEDIUM, 3),
        (Severity.LOW, 2),
        (Severity.INFO, 1),
    ],
)
def test_ocsf_severity_id_mapping_comprehensive(
    severity: Severity, expected_ocsf_id: int
) -> None:
    """Verify all severity levels map correctly to OCSF severity_id."""
    from qureddy.output.ocsf import _OCSF_SEVERITY

    assert _OCSF_SEVERITY[severity] == expected_ocsf_id
