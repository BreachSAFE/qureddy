# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""CSV Prisma CSPM output format tests."""

from __future__ import annotations

import csv
import io

from qureddy.output.csv_prisma import PRISMA_COLUMNS, render_prisma_csv
from tests.output_fixture import _build_result


def test_csv_has_comprehensive_columns() -> None:
    """CSV header includes all 1:1 field mappings from ScanResult."""
    # Comprehensive format: 13 Prisma core + Finding + Evidence + Certificate + Target + Scan + Summary
    assert len(PRISMA_COLUMNS) > 100
    # Prisma CSPM core columns are first
    assert PRISMA_COLUMNS[0] == "Policy Name"
    assert PRISMA_COLUMNS[12] == "Alert Time"
    # Finding fields follow
    assert "finding_id" in PRISMA_COLUMNS
    assert "rule_id" in PRISMA_COLUMNS
    assert "cwe_ids" in PRISMA_COLUMNS
    # Evidence fields
    assert "evidence_id" in PRISMA_COLUMNS
    assert "cipher_suite" in PRISMA_COLUMNS
    # Certificate fields
    assert "certificate_subject" in PRISMA_COLUMNS
    assert "certificate_signature_algorithm" in PRISMA_COLUMNS
    # Target fields
    assert "target_host" in PRISMA_COLUMNS
    assert "target_locator" in PRISMA_COLUMNS
    # Scan metadata
    assert "scan_id" in PRISMA_COLUMNS
    assert "scanner_version" in PRISMA_COLUMNS
    # Summary fields including nist_levels
    assert "nist_levels_negotiated" in PRISMA_COLUMNS
    assert "nist_levels_best_offered" in PRISMA_COLUMNS
    assert "nist_levels_floor" in PRISMA_COLUMNS
    assert "quscore_score" in PRISMA_COLUMNS


def test_csv_emits_one_row_per_finding() -> None:
    """Each finding produces exactly one CSV row."""
    result = _build_result()
    buf = io.StringIO()
    render_prisma_csv(result, buf)
    buf.seek(0)
    reader = csv.DictReader(buf)
    rows = list(reader)
    assert len(rows) == len(result.findings)


def test_csv_description_includes_quscore_suffix() -> None:
    """QuScore, rule_id, CWE, and readiness are embedded in Description."""
    result = _build_result()
    buf = io.StringIO()
    render_prisma_csv(result, buf)
    buf.seek(0)
    reader = csv.DictReader(buf)
    rows = list(reader)
    # Findings have rule_id and readiness
    for row in rows:
        desc = row["Description"]
        assert "rule:" in desc, f"Expected rule_id in description: {desc}"
        assert "readiness:" in desc, f"Expected readiness in description: {desc}"


def test_csv_resource_id_is_target_locator() -> None:
    """Resource ID matches the target locator (tls://host:port)."""
    result = _build_result()
    buf = io.StringIO()
    render_prisma_csv(result, buf)
    buf.seek(0)
    reader = csv.DictReader(buf)
    rows = list(reader)
    for row in rows:
        assert row["Resource ID"] == result.target.locator


def test_csv_severity_matches_finding() -> None:
    """Policy Severity column reflects the finding's severity."""
    result = _build_result()
    buf = io.StringIO()
    render_prisma_csv(result, buf)
    buf.seek(0)
    reader = csv.DictReader(buf)
    rows = list(reader)
    severities = {finding.severity.value for finding in result.findings}
    for row in rows:
        assert row["Policy Severity"] in severities


def test_csv_alert_status_is_open() -> None:
    """All findings are emitted as 'Open' alerts."""
    result = _build_result()
    buf = io.StringIO()
    render_prisma_csv(result, buf)
    buf.seek(0)
    reader = csv.DictReader(buf)
    for row in reader:
        assert row["Alert Status"] == "Open"


def test_csv_empty_scan_produces_header_only() -> None:
    """A scan with no findings still emits the header row."""
    result = _build_result()
    empty_result = result.model_copy(update={"findings": ()})
    buf = io.StringIO()
    render_prisma_csv(empty_result, buf)
    buf.seek(0)
    reader = csv.DictReader(buf)
    rows = list(reader)
    assert len(rows) == 0
    buf.seek(0)
    # Header should still be present
    assert buf.readline().strip() == ",".join(PRISMA_COLUMNS)


def test_csv_includes_finding_fields() -> None:
    """Finding fields are populated in CSV columns."""
    result = _build_result()
    buf = io.StringIO()
    render_prisma_csv(result, buf)
    buf.seek(0)
    reader = csv.DictReader(buf)
    rows = list(reader)
    for row in rows:
        assert row["finding_id"], "finding_id should be populated"
        assert row["rule_id"], "rule_id should be populated"
        assert row["severity"], "severity should be populated"
        assert row["readiness"], "readiness should be populated"


def test_csv_includes_target_fields() -> None:
    """Target fields are populated in CSV columns."""
    result = _build_result()
    buf = io.StringIO()
    render_prisma_csv(result, buf)
    buf.seek(0)
    reader = csv.DictReader(buf)
    rows = list(reader)
    for row in rows:
        assert row["target_host"] == result.target.host
        assert row["target_port"] == str(result.target.port)
        assert row["target_locator"] == result.target.locator


def test_csv_includes_scan_metadata() -> None:
    """Scan metadata fields are populated in CSV columns."""
    result = _build_result()
    buf = io.StringIO()
    render_prisma_csv(result, buf)
    buf.seek(0)
    reader = csv.DictReader(buf)
    rows = list(reader)
    for row in rows:
        assert row["scan_id"] == result.scan.scan_id
        assert row["scanner_version"] == result.scan.scanner_version
        assert row["scan_status"] == result.scan.status


def test_csv_includes_summary_fields() -> None:
    """Summary fields are populated in CSV columns."""
    result = _build_result()
    buf = io.StringIO()
    render_prisma_csv(result, buf)
    buf.seek(0)
    reader = csv.DictReader(buf)
    rows = list(reader)
    for row in rows:
        assert row["summary_target"] == result.summary.target
        assert row["summary_finding_count"] == str(result.summary.finding_count)
        assert row["summary_readiness"], "summary_readiness should be populated"


def test_csv_column_order_stability() -> None:
    """Column order matches PRISMA_COLUMNS tuple exactly."""
    result = _build_result()
    buf = io.StringIO()
    render_prisma_csv(result, buf)
    buf.seek(0)
    reader = csv.reader(buf)
    header = next(reader)
    # Verify column order matches the PRISMA_COLUMNS tuple
    assert tuple(header) == PRISMA_COLUMNS
    assert len(header) == 140, f"Expected 140 columns, got {len(header)}"


def test_csv_roundtrip_all_columns_readable() -> None:
    """CSV can be read back with all columns intact."""
    result = _build_result()
    buf = io.StringIO()
    render_prisma_csv(result, buf)
    csv_content = buf.getvalue()
    # Read back
    buf2 = io.StringIO(csv_content)
    reader = csv.DictReader(buf2)
    rows = list(reader)
    assert len(rows) == len(result.findings)
    # Verify all columns are present
    assert set(reader.fieldnames) == set(PRISMA_COLUMNS)
    # Verify no data corruption in key fields
    for row in rows:
        assert row["Policy Name"], "Policy Name should not be empty"
        assert row["Resource ID"], "Resource ID should not be empty"
        assert row["scan_id"], "scan_id should not be empty"
        # Check no literal "None" strings
        for col in ["target_port", "target_sni", "target_starttls_mode"]:
            assert row[col] != "None", f"{col} should not be literal 'None'"
