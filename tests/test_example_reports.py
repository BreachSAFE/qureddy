# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Verify the exported lab files still describe one scan, even without a converter."""

from __future__ import annotations

import csv
import json
import shutil
from pathlib import Path

import pytest

from qureddy.core.models import ScanResult
from qureddy.output.email_document import validate_email_html, validate_email_pdf

_REPORTS = Path(__file__).parent / "artifacts/reports"


@pytest.fixture(scope="module")
def scan() -> ScanResult:
    return ScanResult.model_validate_json((_REPORTS / "delivery.json").read_bytes())


def test_saved_csv_matches_scan_and_includes_contributions(scan: ScanResult) -> None:
    with (_REPORTS / "delivery.csv").open(newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == len(scan.findings) == 2
    for row, finding in zip(rows, scan.findings, strict=True):
        assert len(row) == 140
        assert row["scan_id"] == scan.scan.scan_id
        assert row["finding_id"] == finding.id
        assert row["quscore_score"] == "725"
        for key, value in scan.quscore_metadata_for(finding).items():
            if key.endswith("_points"):
                assert f"{key}:{value}" in row["Description"]


def test_saved_cbom_and_sarif_preserve_finding_identity(scan: ScanResult) -> None:
    bom = json.loads((_REPORTS / "delivery.cdx.json").read_bytes())
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props["qureddy:scan.id"] == scan.scan.scan_id
    assert props["qureddy:scan.quscore"] == "725"
    assert sorted(a["bom-ref"] for a in bom["annotations"]) == sorted(
        f"annotation/finding/{f.finding_hash}" for f in scan.findings
    )
    run = json.loads((_REPORTS / "delivery.sarif").read_bytes())["runs"][0]
    assert run["automationDetails"]["id"] == scan.scan.scan_id
    results = [r["properties"] for r in run["results"]]
    assert sorted(r["finding_id"] for r in results) == sorted(f.id for f in scan.findings)
    assert all(r["quscore"] == 725 for r in results)


def test_saved_event_streams_keep_both_findings(scan: ScanResult) -> None:
    ids = sorted(f.id for f in scan.findings)
    events = [json.loads(line) for line in (_REPORTS / "delivery.jsonl").read_bytes().splitlines()]
    summary = events.pop()
    assert summary["type"] == "scan_summary"
    assert summary["scan_id"] == scan.scan.scan_id
    assert summary["quscore"]["score"] == 725
    assert sorted(e["finding_hash"] for e in events) == sorted(
        f.finding_hash for f in scan.findings
    )
    nuclei = (_REPORTS / "delivery.nuclei.jsonl").read_bytes().splitlines()
    metadata = [json.loads(line)["meta"] for line in nuclei]
    assert sorted(m["qureddy:finding_id"] for m in metadata) == ids
    assert all(m["qureddy:scan_id"] == scan.scan.scan_id for m in metadata)
    assert all(m["qureddy:quscore"] == 725 for m in metadata)
    ocsf = (_REPORTS / "delivery.ocsf.jsonl").read_bytes().splitlines()
    assert sorted(json.loads(line)["finding_info"]["uid"] for line in ocsf) == ids


def test_saved_html_displays_the_recorded_grade(scan: ScanResult) -> None:
    html = (_REPORTS / "delivery.html").read_text(encoding="utf-8")
    assert scan.scan.scan_id in html
    validate_email_html(scan, html)


@pytest.mark.skipif(not shutil.which("pdftotext"), reason="requires Poppler for PDF validation")
def test_saved_pdf_displays_the_recorded_grade(scan: ScanResult) -> None:
    validate_email_pdf(scan, (_REPORTS / "delivery.pdf").read_bytes())
