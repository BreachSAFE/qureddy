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

from qureddy.core.ids import canonicalize_scan_result, finding_identity_hash
from qureddy.output.cbom import build_cbom_payload
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.output.json import render_json
from qureddy.output.jsonl import render_jsonl
from qureddy.output.nuclei_jsonl import render_nuclei_jsonl
from qureddy.scanners.email.report import import_email
from tests._email_score import assert_email_score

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
    assert_email_score(scan, "provider", "ungraded")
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
    assert json.loads(document.getvalue())["findings"][0]["postmaster"] == {
        "compliance": rows,
        "verdicts": evidence["verdicts"],
    }
    assert json.loads(lines.getvalue().splitlines()[-1])["email_evidence"][0]["email"] == evidence
    properties = build_cbom_payload(scan)["metadata"]["properties"]
    (report,) = [p["value"] for p in properties if p["name"] == "qureddy:email.postmaster"]
    assert json.loads(report) == evidence


def _identities(scan: ScanResult) -> tuple[str, str, str]:
    """The two external parsers discard custom fields and use different duplicate keys."""
    rows, events = StringIO(), StringIO()
    render_prisma_csv(scan, rows)
    render_nuclei_jsonl(scan, events)
    rows.seek(0)
    (row,) = csv.DictReader(rows)
    event = json.loads(events.getvalue())
    (finding,) = scan.findings
    digest = finding_identity_hash(finding)
    assert canonicalize_scan_result(scan).findings == (finding,)
    assert row["finding_hash"] == event["meta"]["qureddy:finding_hash"] == digest
    assert row["Cloud Account Id"] == scan.assets[0].id
    return digest, row["Policy Name"], event["template-id"]


def test_changed_provider_outcomes_have_distinct_import_keys(tmp_path: Path) -> None:
    """#1624. A compliant row must never absorb a later failure on the same domain."""
    rows = {"DKIM": "COMPLIANT", "SPF": "COMPLIANT"}
    scans = [
        _report(tmp_path / "rows.json", {**rows, "DKIM": state})
        for state in ("COMPLIANT", "NEEDS_WORK", "STATE_UNSPECIFIED")
    ]
    for status in ("COMPLIANT", "NEEDS_WORK"):
        verdicts = {"oneClickUnsubscribeVerdict": {"status": {"status": status}}}
        scans.append(_report(tmp_path / "verdict.json", rows, verdicts))
    assert len({scan.assets[0].id for scan in scans}) == 1
    identities = [_identities(scan) for scan in scans]
    for keys in zip(*identities, strict=True):
        assert len(set(keys)) == len(scans)
    replay = _report(tmp_path / "replay.json", dict(reversed(rows.items())))
    assert replay.scan.scan_id != scans[0].scan.scan_id
    assert _identities(replay) == identities[0]


def test_provider_reason_changes_are_visible_to_importers(tmp_path: Path) -> None:
    """One status can describe different provider conclusions."""
    outcomes = []
    for reason in ("NO_UNSUB_GENERAL", "NO_UNSUB_SPAM_REPORTS"):
        verdict = {"status": {"status": "NEEDS_WORK"}, "reason": reason}
        scan = _report(tmp_path / "reason.json", {}, {"oneClickUnsubscribeVerdict": verdict})
        outcomes.append(_identities(scan))
    for first, second in zip(*outcomes, strict=True):
        assert first != second


def test_rate_sample_does_not_split_compliance_identity(tmp_path: Path) -> None:
    """An observation changes evidence. Only a changed compliance outcome opens a new key."""
    scans = []
    path = tmp_path / "rate.json"
    for day, rate in (("2026-10-10", 0.05), ("2026-10-11", 0.06)):
        report = {
            "domain": _DOMAIN,
            "compliance": {"DKIM": "NEEDS_WORK"},
            "daily": [{"kind": "SPAM_RATE", "filter": "", "day": day, "rate": rate}],
        }
        path.write_text(json.dumps({"postmaster": report}))
        scans.append(import_email(_DOMAIN, path))
    first, second = scans
    assert first.evidence[0].id != second.evidence[0].id
    assert _identities(first) == _identities(second)
