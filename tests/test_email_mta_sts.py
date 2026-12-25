# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved MTA-STS policy → publication-only credit and distinct finding identities."""

from __future__ import annotations

import csv
import json
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.core.ids import finding_identity_hash
from qureddy.core.models import ScanResult
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.output.jsonl_finding import finding_record
from qureddy.output.nuclei_jsonl import nuclei_event
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import Finding

_PROFILE = Path(__file__).parent / "fixtures/email/profiles/qureddy.test.json"
_RULE = "email.mta_sts"
_CASES = {
    "indicator": 25,
    "mx_unknown": 25,
    "unverified": 25,
    "testing": 0,
    "zero_lifetime": 0,
    "none": 0,
    "mismatch": 0,
}


def _document(policy: str, case: str) -> str:
    if case in {"testing", "none"}:
        return policy.replace("enforce", case)
    if case == "zero_lifetime":
        return policy.replace("604800", "0")
    if case == "mismatch":
        return policy.replace("*.qureddy.test", "other.qureddy.test")
    return policy


def _snapshot(tmp_path: Path, case: str, *, reordered: bool = False) -> ScanResult:
    """Vary only the saved domain indicator, document and route data from the profile."""
    profile = json.loads(_PROFILE.read_bytes())
    rows = [r for r in profile["dns"] if r["name"].startswith("_mta-sts.")]
    if case not in {"indicator", "mx_unknown"}:
        rows.append(next(r for r in profile["dns"] if r["rrtype"] == "MX"))
    if reordered:
        rows.reverse()
        for record in rows:
            record["observed_at"] = "2026-12-25T02:00:00Z"
    profile["dns"] = rows
    policy = profile.pop("sts_policy")
    if case != "indicator":
        policy = _document(policy, case)
        profile["sts_policy"] = policy.replace("\n", "\r\n") if reordered else policy
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    return import_email(None, path)


def _finding(result: ScanResult) -> Finding:
    (finding,) = (f for f in result.findings if f.rule_id == _RULE)
    return finding


@pytest.mark.parametrize("case", _CASES)
def test_saved_control_cannot_establish_authenticated_enforcement(
    tmp_path: Path, case: str
) -> None:
    result = _snapshot(tmp_path, case)
    finding = _finding(result)
    assert finding.finding_type == f"{_RULE}.{case}"
    score = result.summary.quscore
    assert score
    (factor,) = score.factors
    assert factor.points == _CASES[case]
    assert score.score == 300 + factor.points
    assert "indicator" in finding.description.lower()
    assert "unverified" in finding.description.lower()
    assert ScanResult.model_validate_json(result.model_dump_json()) == result
    _assert_sources(result, finding, factor.source)


def _assert_sources(result: ScanResult, finding: Finding, source: str | None) -> None:
    records = {e.evidence_type: e.id for e in result.evidence}
    assert source == records["dns.txt"]
    assert set(finding.evidence_ids) == set(records.values())


def _assert_exports(result: ScanResult, finding: Finding, digest: str) -> None:
    assert finding_record(result, finding)["finding_hash"] == digest
    event = nuclei_event(result, finding)
    assert event.meta
    assert event.meta["qureddy:finding_hash"] == digest
    assert event.template_id == f"{_RULE}:{digest}"
    output = StringIO()
    render_prisma_csv(result, output)
    output.seek(0)
    (row,) = (item for item in csv.DictReader(output) if item["rule_id"] == _RULE)
    assert row["finding_hash"] == digest
    assert row["Policy Name"] == f"{finding.title} [{digest}]"


def test_state_hashes_survive_reorder_and_flat_exports(tmp_path: Path) -> None:
    hashes = set()
    for case in _CASES:
        result = _snapshot(tmp_path, case)
        finding = _finding(result)
        digest = finding.finding_hash
        assert digest
        assert digest == _finding(_snapshot(tmp_path, case, reordered=True)).finding_hash
        reworded = finding.model_copy(update={"description": "Different wording."})
        assert finding_identity_hash(reworded) == digest
        _assert_exports(result, finding, digest)
        hashes.add(digest)
    assert len(hashes) == len(_CASES)
