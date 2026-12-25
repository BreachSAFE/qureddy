# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Postmaster v2 rowData → canonical finding → CSV and Nuclei descriptions.

These synthetic responses exercise the wire schema without using a Google account.
"""

from __future__ import annotations

import csv
import json
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.output.cbom import build_cbom_payload
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.output.json import render_json
from qureddy.output.jsonl import render_jsonl
from qureddy.output.nuclei_jsonl import render_nuclei_jsonl
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_DOMAIN = "qureddy.test"


def _report(
    path: Path, rows: dict[str, str], verdicts: dict[str, object] | None = None
) -> ScanResult:
    data = {
        "domainId": _DOMAIN,
        "rowData": [
            {"requirement": key, "status": {"status": value}} for key, value in rows.items()
        ],
        **(verdicts or {}),
    }
    response = {"name": f"domains/{_DOMAIN}/complianceStatus", "complianceData": data}
    path.write_text(json.dumps({"postmaster_v2": {"domain": _DOMAIN, "compliance": response}}))
    return import_email(_DOMAIN, path)


def _descriptions(scan: ScanResult) -> tuple[str, str]:
    rows, events = StringIO(), StringIO()
    render_prisma_csv(scan, rows)
    render_nuclei_jsonl(scan, events)
    rows.seek(0)
    (row,) = csv.DictReader(rows)
    assert len(row) == 140
    return row["Description"], json.loads(events.getvalue())["info"]["description"]


@pytest.mark.parametrize(
    ("rows", "coverage"),
    [
        ({"DKIM": "NEEDS_WORK"}, "complete"),
        ({"DKIM": "COMPLIANT"}, "complete"),
        ({"SPF": "COMPLIANT", "DKIM": "NEEDS_WORK"}, "complete"),
        ({"DMARC_POLICY": "STATE_UNSPECIFIED", "DKIM": "COMPLIANT"}, "partial"),
        ({"COMPLIANCE_REQUIREMENT_UNSPECIFIED": "NEEDS_WORK"}, "partial"),
    ],
)
def test_requirements_in_finding_exports(
    tmp_path: Path, rows: dict[str, str], coverage: str
) -> None:
    """Complete coverage describes data availability even when a requirement needs work."""
    scan = _report(tmp_path / "rows.json", rows)
    assert scan.summary.quscore is None
    assert scan.coverage[-2].state.value == coverage
    for text in _descriptions(scan):
        assert f"Compliance coverage {coverage}" in text
        assert "Daily rates coverage not run" in text
        for name, status in rows.items():
            assert text.count(f"Requirement {name} {status}.") == 1


def test_requirements_and_standalone_verdicts(tmp_path: Path) -> None:
    """A similarly named verdict can disagree with a row. Both are provider evidence."""
    rows = {"ONE_CLICK_UNSUBSCRIBE": "COMPLIANT", "DKIM": "NEEDS_WORK"}
    verdicts: dict[str, object] = {
        "oneClickUnsubscribeVerdict": {
            "status": {"status": "NEEDS_WORK"},
            "reason": "NO_UNSUB_GENERAL",
        },
    }
    scan = _report(tmp_path / "mixed.json", rows, verdicts)
    replay = _report(tmp_path / "reordered.json", dict(reversed(rows.items())), verdicts)
    descriptions = _descriptions(scan)
    assert descriptions == _descriptions(replay)
    for text in descriptions:
        assert "Requirement ONE_CLICK_UNSUBSCRIBE COMPLIANT." in text
        assert "Requirement DKIM NEEDS_WORK." in text
        assert "One click unsubscribe verdict NEEDS_WORK (NO_UNSUB_GENERAL)." in text
    _assert_mixed_evidence(scan, rows)


def _assert_mixed_evidence(scan: ScanResult, rows: dict[str, str]) -> None:
    """Finding text must preserve the distinction already present in structured reports."""
    document, lines = StringIO(), StringIO()
    render_json(scan, document)
    render_jsonl(scan, lines)
    evidence = json.loads(document.getvalue())["evidence"][0]["email"]
    assert evidence["compliance"] == rows
    assert evidence["verdicts"]["one_click_unsubscribe"]["status"] == "NEEDS_WORK"
    assert json.loads(lines.getvalue().splitlines()[-1])["email_evidence"][0]["email"] == evidence
    properties = build_cbom_payload(scan)["metadata"]["properties"]
    (report,) = [p["value"] for p in properties if p["name"] == "qureddy:email.postmaster"]
    assert json.loads(report) == evidence
