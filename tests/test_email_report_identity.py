# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""One changed projection of the saved delivery must invalidate the report set (#1593)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from tests import test_email_report_check as checks
from tests.test_email_report_check import _check_rejection

# Reuse the full set of real CLI exports and the manifest refresh helper.
original = checks.original
reports = checks.reports


@pytest.mark.parametrize("artifact", ["report.jsonl", "bundle/scan.jsonl"])
@pytest.mark.parametrize("change", ["missing", "duplicate", "wrong_id"])
def test_summary_evidence(reports: Path, artifact: str, change: str) -> None:
    """A correct event count can coexist with a truncated or unrelated summary."""
    path = reports / artifact
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    summary = rows[-1]
    evidence = summary["email_evidence"]
    if change == "missing":
        evidence.pop()
    elif change == "duplicate":
        evidence[1] = evidence[0]
    else:
        evidence[0]["id"] = "wrong"
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    _check_rejection(reports, path)


@pytest.mark.parametrize("artifact", ["report.jsonl", "bundle/scan.jsonl"])
@pytest.mark.parametrize(
    ("field", "value"),
    [("scanner", "ssh"), ("status", "failed"), ("scan_id", "other-run")],
)
def test_summary_identity(reports: Path, artifact: str, field: str, value: str) -> None:
    """Standalone events and summary identify their own scan, independent of report.json."""
    path = reports / artifact
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    rows[-1][field] = value
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    _check_rejection(reports, path)


@pytest.mark.parametrize("artifact", ["report.jsonl", "report.nuclei"])
@pytest.mark.parametrize("field", ["host", "template-id"])
def test_event_identity(reports: Path, artifact: str, field: str) -> None:
    """The importer's event key must still name the rule and host carried by the finding."""
    path = reports / artifact
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    rows[0][field] = "other.test" if field == "host" else rows[1][field]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    _check_rejection(reports, path)


@pytest.mark.parametrize("artifact", ["report.cbom", "bundle/scan.cdx.json"])
@pytest.mark.parametrize("change", ["swapped", "missing"])
def test_cbom_evidence_pairing(reports: Path, artifact: str, change: str) -> None:
    """Matching ID sets alone cannot prove which evidence item each payload describes."""
    path = reports / artifact
    bom = json.loads(path.read_bytes())
    props = bom["metadata"]["properties"]
    mail = [p for p in props if p["name"].startswith("qureddy:email.evidence/")]
    if change == "swapped":
        first, second = [p for p in mail if p["name"].endswith(".id")]
        first["value"], second["value"] = second["value"], first["value"]
    else:
        props.remove(next(p for p in mail if p["name"].endswith(".context")))
    path.write_text(json.dumps(bom))
    _check_rejection(reports, path)


@pytest.mark.parametrize("artifact", ["report.csv", "bundle/findings.csv"])
@pytest.mark.parametrize(
    ("field", "value"), [("summary_target", "wrong"), ("summary_finding_count", "1")]
)
def test_csv_summary(reports: Path, artifact: str, field: str, value: str) -> None:
    """Every row must describe the same scan even when its finding columns are intact."""
    path = reports / artifact
    with path.open(newline="") as stream:
        rows = list(csv.reader(stream))
    rows[1][rows[0].index(field)] = value
    with path.open("w", newline="") as stream:
        csv.writer(stream).writerows(rows)
    _check_rejection(reports, path)


@pytest.mark.parametrize("field", ["info", "coverage"])
def test_null_event_fields_report_the_affected_file(reports: Path, field: str) -> None:
    """A broken stream needs a named validation error without an attribute traceback."""
    path = reports / "report.jsonl"
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    if field == "info":
        rows[0]["info"] = None
    else:
        rows[-1]["coverage"][0] = None
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    _check_rejection(reports, path)
