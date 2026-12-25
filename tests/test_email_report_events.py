# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Guard scoped assessments on individual offline email events (#1654)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests import test_email_report_check as checks
from tests.test_email_report_check import _check_rejection

original = checks.original
reports = checks.reports


@pytest.mark.parametrize("artifact", ["report.jsonl", "bundle/scan.jsonl"])
def test_event_grade_disagrees_with_summary(reports: Path, artifact: str) -> None:
    path = reports / artifact
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    del rows[0]["info"]["metadata"]["quscore_status"]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    _check_rejection(reports, path)


@pytest.mark.parametrize("change", ["run", "scope", "duplicate", "evidence"])
def test_sarif_assessment(reports: Path, change: str) -> None:
    path = reports / "report.sarif"
    document = json.loads(path.read_bytes())
    run = document["runs"][0]
    rows = run["results"]
    if change == "run":
        run["properties"]["qureddy:assessment"]["quscore"] += 1
    elif change == "scope":
        rows[0]["properties"]["quscore_scope"] = "policy"
    elif change == "duplicate":
        rows[1] = rows[0]
    else:
        rows[0]["properties"]["evidence_ids"] = []
    path.write_text(json.dumps(document))
    _check_rejection(reports, path)


@pytest.mark.parametrize("change", ["method", "subject", "duplicate", "missing"])
def test_ocsf_assessment(reports: Path, change: str) -> None:
    path = reports / "report.ocsf"
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    items = rows[0]["enrichments"]
    grade = next(item for item in items if item["type"] == "qureddy_assessment")
    if change == "method":
        grade["data"]["quscore_method"] = "other"
    elif change == "subject":
        grade["value"] = "email://other.test"
    elif change == "duplicate":
        rows[1] = rows[0]
    else:
        items.remove(grade)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    _check_rejection(reports, path)


@pytest.mark.parametrize(
    "change", ["uri", "name", "fullyQualifiedName", "kind", "missing", "extra"]
)
def test_sarif_subject(reports: Path, change: str) -> None:
    """A matching grade and fingerprint cannot repair an altered second result's location."""
    path = reports / "report.sarif"
    document = json.loads(path.read_bytes())
    locations = document["runs"][0]["results"][1]["locations"]
    if change == "missing":
        locations.clear()
    elif change == "extra":
        locations.append(locations[0])
    elif change == "uri":
        locations[0]["physicalLocation"]["artifactLocation"]["uri"] = "email://other.test"
    else:
        locations[0]["logicalLocations"][0][change] = "other.test"
    path.write_text(json.dumps(document))
    _check_rejection(reports, path)
