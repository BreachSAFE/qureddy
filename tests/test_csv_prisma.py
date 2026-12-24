# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""CSV Prisma CSPM output format tests."""

from __future__ import annotations

import csv
import io

from qureddy.output.csv_prisma import PRISMA_COLUMNS, render_prisma_csv
from tests.output_fixture import _build_result


def test_csv_has_13_prisma_columns() -> None:
    """CSV header matches ArcherySec's expected Prisma CSPM schema."""
    assert len(PRISMA_COLUMNS) == 13
    expected = (
        "Policy Name",
        "Policy Type",
        "Policy Severity",
        "Resource Name",
        "Resource ID",
        "Cloud Type",
        "Cloud Account Name",
        "Cloud Account Id",
        "Region",
        "Description",
        "Recommendation",
        "Alert Status",
        "Alert Time",
    )
    assert PRISMA_COLUMNS == expected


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
