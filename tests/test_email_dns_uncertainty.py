# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""A missing SPF policy and an unavailable fallback have different grading semantics."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console

from qureddy.core.email_score import EmailScore
from qureddy.core.models import ScanResult
from qureddy.output.jsonl_summary import summary_record
from qureddy.output.rich4.assessment import print_outcome
from qureddy.scanners.email.report import import_email

_MAIL = Path(__file__).parent / "fixtures/email"
_PROFILE = _MAIL / "profiles/qureddy.test.json"


def _scan(tmp_path: Path, state: str, *, mixed: bool = False) -> ScanResult:
    """Use the four published TXT controls from #1670. Leave SMTP out unless supplied."""
    data = json.loads(_PROFILE.read_bytes())
    data["dns"] = [row for row in data["dns"] if row["rrtype"] == "TXT"]
    data.pop("sts_policy")
    spf = next(row for row in data["dns"] if row["name"] == data["domain"])
    if state in {"nodata", "nxdomain", "error"}:
        spf.update(status=state, values=[], dnssec="indeterminate")
    elif state == "redirect":
        spf["values"] = ["v=spf1 redirect=_spf.qureddy.test"]
    elif state == "bogus":
        spf["dnssec"] = "bogus"
    if mixed:
        data["local"] = json.loads((_MAIL / "delivery.json").read_bytes())["local"]
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return import_email(None, path)


@pytest.mark.parametrize("state", ["error", "bogus", "redirect"])
def test_unresolved_spf_keeps_subtotal_without_a_false_letter(tmp_path: Path, state: str) -> None:
    result = _scan(tmp_path, state)
    score = result.summary.quscore
    assert isinstance(score, EmailScore)
    assert score.score == 525
    assert "Provisional subtotal 525" in score.limitation
    assert score.rating is None
    assert score.provisional
    assert "100" in score.limitation
    assert "SPF" in score.limitation
    assert ("redirect" if state == "redirect" else "unavailable") in score.limitation
    assert ScanResult.model_validate_json(result.model_dump_json()) == result
    assert summary_record(result)["quscore"]["rating"] is None
    action = result.summary.interpretation
    assert action
    if state == "bogus":
        assert "email.spf.unassessed" in action.reason_codes
        assert "DNSSEC" in action.recommended_action
    else:
        assert "SPF" in action.recommended_action
    flat = result.summary.quscore_metadata()
    assert flat["quscore"] == 525
    assert "quscore_rating" not in flat
    stream = StringIO()
    print_outcome(Console(file=stream, width=100, highlight=False), result, verbosity=0)
    text = " ".join(stream.getvalue().split())
    assert "525 (D)" not in text
    assert "525" in text
    assert "provisional" in text.lower()


@pytest.mark.parametrize(
    ("state", "expected"), [("baseline", 625), ("nodata", 525), ("nxdomain", 525)]
)
def test_definitive_query_results_keep_the_same_grade(
    tmp_path: Path, state: str, expected: int
) -> None:
    report = _scan(tmp_path, state)
    score = report.summary.quscore
    assert isinstance(score, EmailScore)
    assert score.score == expected
    assert score.rating
    assert score.rating.value == ("C" if state == "baseline" else "D")
    assert not score.provisional


def test_unresolved_policy_cannot_change_a_delivery_grade(tmp_path: Path) -> None:
    baseline = _scan(tmp_path, "baseline", mixed=True)
    result = _scan(tmp_path, "error", mixed=True)
    assert result.summary.quscore == baseline.summary.quscore
    policy = result.summary.policy_score
    assert policy
    assert policy.score == 525
    assert policy.rating is None
    assert ScanResult.model_validate_json(result.model_dump_json()) == result


def test_unresolved_weight_inside_one_band_withholds_the_letter(tmp_path: Path) -> None:
    """The 325 to 425 interval stays in F, but the SPF policy remains unresolved."""
    profile = json.loads(_PROFILE.read_bytes())
    rows = {row["name"]: row for row in profile["dns"] if row["rrtype"] == "TXT"}
    rows["qureddy.test"].update(status="error", values=[], dnssec="indeterminate")
    data = {"domain": "qureddy.test", "dns": [rows["qureddy.test"], rows["_mta-sts.qureddy.test"]]}
    path = tmp_path / "partial.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    score = import_email(None, path).summary.quscore
    assert isinstance(score, EmailScore)
    assert score.score == 325
    assert score.rating is None
    assert score.status == "provisional"
    assert "325 to 425" in score.limitation
    assert "100 points unresolved" in score.limitation


@pytest.mark.parametrize("state", ["error", "redirect"])
def test_only_unresolved_policy_preserves_the_reason(tmp_path: Path, state: str) -> None:
    _scan(tmp_path, state)
    path = tmp_path / "policy.json"
    profile = json.loads(path.read_bytes())
    profile["dns"] = [row for row in profile["dns"] if row["name"] == profile["domain"]]
    path.write_text(json.dumps(profile), encoding="utf-8")
    report = import_email(None, path)
    score = report.summary.quscore
    assert isinstance(score, EmailScore)
    assert score.score is None
    assert score.rating is None
    assert score.status == "insufficient"
    assert score.policy_gaps
    assert "SPF" in score.limitation
    assert ("redirect" if state == "redirect" else "unavailable") in score.limitation
    assert ScanResult.model_validate_json(report.model_dump_json()) == report
