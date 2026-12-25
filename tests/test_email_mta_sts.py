# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved policy or route → distinct MTA-STS publication and enforcement credit."""

from __future__ import annotations

import csv
import json
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from pydantic import ValidationError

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


def _route(
    tmp_path: Path, fetch: str | None, mode: str | None, age: int | None, match: bool | None
) -> ScanResult:
    """Saved recipient route → traceable policy factor independent of the domain profile."""
    route = {
        "recipient_domain": "qureddy.test",
        "mx": "mx.qureddy.test",
        "observed_at": "2026-12-24T00:00:00Z",
        "sts_id": "one",
        "sts_fetch": fetch,
        "sts_mode": mode,
        "sts_max_age": age,
        "sts_mx_match": match,
    }
    local = {"author_domain": "qureddy.test", "run_id": "a" * 32, "route": route}
    source = tmp_path / "route.json"
    source.write_text(json.dumps({"local": local}), encoding="utf-8")
    return import_email(None, source)


@pytest.mark.parametrize(
    ("fetch", "mode", "age", "match", "points"),
    [
        ("validated", "testing", 3600, True, 0),
        ("validated", "none", 3600, True, 0),
        ("validated", "enforce", 0, True, 0),
        ("validated", "enforce", 3600, False, 0),
        ("validated", "enforce", 3600, True, 125),
        ("validated", "enforce", 3600, None, 25),
        ("expired", "enforce", 3600, True, 25),
        ("failed", None, None, None, 25),
        (None, None, None, None, 25),
    ],
)
def test_route_credit_requires_active_matching_policy(
    tmp_path: Path,
    fetch: str | None,
    mode: str | None,
    age: int | None,
    match: bool | None,
    points: int,
) -> None:
    result = _route(tmp_path, fetch, mode, age, match)
    score = result.summary.quscore
    assert score
    (factor,) = score.factors
    assert factor.source in {row.id for row in result.evidence}
    assert (factor.points, score.score) == (points, 300 + points)
    assert ScanResult.model_validate_json(result.model_dump_json()) == result


def test_replay_rejects_indicator_credit_when_known_route_mismatches(tmp_path: Path) -> None:
    result = _route(tmp_path, "validated", "enforce", 3600, None)
    data = result.model_dump(mode="json")
    (row,) = [item for item in data["evidence"] if item.get("email", {}).get("route")]
    row["email"]["route"]["sts_mx_match"] = False
    with pytest.raises(ValidationError, match=r"scores? differs? from .*linked evidence"):
        ScanResult.model_validate(data)
