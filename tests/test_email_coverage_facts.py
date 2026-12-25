# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved email evidence → canonical coverage facts → CLI and structured exports."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from rich.cells import cell_len

from qureddy.output.cbom import build_cbom_payload
from qureddy.output.jsonl_summary import summary_record
from qureddy.output.rich4 import render_rich4
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_MAIL = Path(__file__).parent / "fixtures/email"
_PROFILE = _MAIL / "profiles/qureddy.test.json"
_DELIVERY = _MAIL / "delivery.json"


def _report(tmp_path: Path, variant: str) -> ScanResult:
    profile = json.loads(_PROFILE.read_bytes())
    if variant in {"error", "missing"}:
        profile.pop("sts_policy")
        profile["dns"] = [row for row in profile["dns"] if row["rrtype"] == "TXT"]
        state = "error" if variant == "error" else "nodata"
        profile["dns"][0].update(status=state, values=[], dnssec="indeterminate")
    if variant == "null":
        mx = next(row for row in profile["dns"] if row["rrtype"] == "MX")
        mx["values"] = ["0 ."]
    if variant in {"mixed", "failed"}:
        profile["local"] = json.loads(_DELIVERY.read_bytes())["local"]
        if variant == "failed":
            profile["local"]["transport"]["certificate_validation"] = "fail"
    path = tmp_path / "email.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    return import_email(None, path)


def _rows(result: ScanResult) -> tuple[str, ...]:
    posture = result.summary.interpretation
    assert posture
    rows = posture.display.evaluation.observed_facts[:3]
    assert len(rows) == 3
    assert rows[0].startswith("DNS policy · ")
    assert rows[1].startswith("DNSSEC · ")
    assert rows[2].startswith("SMTP transport · ")
    stream = StringIO()
    render_rich4(result, stream)
    view = stream.getvalue().partition("Collectors")[0]
    assert max(map(cell_len, view.splitlines())) <= 80
    assert all(" ".join(view.split()).count(row) == 1 for row in rows)
    return rows


def test_one_set_of_coverage_facts_reaches_all_four_projections(tmp_path: Path) -> None:
    result = _report(tmp_path, "policy")
    rows = _rows(result)
    assert "4 of 5 controls assessed" in rows[0]
    assert "6 secure" in rows[1]
    assert "reported" in rows[1]
    assert "local check not run" in rows[1]
    assert rows[2].endswith("Not assessed")
    payload = json.loads(result.model_dump_json())
    display = payload["summary"]["interpretation"]["display"]
    assert display["evaluation"]["observed_facts"][:3] == list(rows)
    record = summary_record(result)["interpretation"]
    assert record["evaluation"]["observed_facts"][:3] == list(rows)
    properties = build_cbom_payload(result)["metadata"]["properties"]
    facts = next(p["value"] for p in properties if p["name"].endswith(".observed_facts"))
    assert facts.startswith(" | ".join(rows))


@pytest.mark.parametrize(("variant", "count"), [("error", 2), ("missing", 3)])
def test_inconclusive_lookup_and_confirmed_absence_are_distinct(
    tmp_path: Path, variant: str, count: int
) -> None:
    result = _report(tmp_path, variant)
    policy, validation, transport = _rows(result)
    assert f"{count} of 5 controls assessed" in policy
    assert "3 secure" in validation
    assert "1 indeterminate" in validation
    assert "Not assessed" in transport
    assert result.summary.interpretation
    assert "SPF" in result.summary.interpretation.recommended_action


def test_null_mx_excludes_inapplicable_inbound_checks(tmp_path: Path) -> None:
    policy, _, transport = _rows(_report(tmp_path, "null"))
    assert "3 of 3 controls assessed" in policy
    assert "Not applicable" in transport
    assert "Null MX" in transport


@pytest.mark.parametrize(
    ("variant", "detail"), [("mixed", "TLSv1.3"), ("failed", "peer check failed")]
)
def test_a_recorded_hop_keeps_its_own_outcome(tmp_path: Path, variant: str, detail: str) -> None:
    result = _report(tmp_path, variant)
    assert detail in _rows(result)[2]
    assert result.summary.policy_score
    assert result.summary.policy_score.score == 750


def test_delivery_without_dns_gets_no_inferred_policy() -> None:
    result = import_email(None, _DELIVERY)
    assert result.summary.interpretation
    facts = result.summary.interpretation.display.evaluation.observed_facts
    assert not any(row.startswith(("DNS policy ·", "DNSSEC ·")) for row in facts)
