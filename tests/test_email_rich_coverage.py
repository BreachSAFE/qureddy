# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved receipt → compact Rich coverage or full collector ledger → unchanged JSON."""

from __future__ import annotations

import json
from io import StringIO
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from rich.cells import cell_len

from qureddy.core.coverage import CoverageReceipt, CoverageState, FailureCategory
from qureddy.output.rich4 import render_rich4
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_FIXTURES = Path(__file__).parent / "fixtures/email"


def _collectors(result: ScanResult, *, verbosity: int = 0) -> str:
    stream = StringIO()
    render_rich4(result, stream, verbosity=verbosity)
    _, marker, rest = stream.getvalue().partition("Collectors")
    assert marker
    rows = rest.partition("Observed cryptography")[0]
    assert max(map(cell_len, rows.splitlines())) <= 80
    return " ".join(rows.split())


@pytest.mark.parametrize(("filename", "count"), [("delivery.json", 7), ("delivery.eml", 8)])
@pytest.mark.parametrize("verbosity", [0, 1, 2])
def test_optional_coverage_retains_scope_names_without_repeating_rows(
    filename: str, count: int, verbosity: int
) -> None:
    """An unmeasured scope stays visible without repeating the same empty columns."""
    scan = import_email(None, _FIXTURES / filename)
    original = scan.model_dump_json()
    compact = _collectors(scan, verbosity=verbosity)
    assert f"{count} not run" in compact
    assert "-vvv" in compact
    assert "not_run" not in compact
    assert "No response supplied" not in compact
    for receipt in scan.coverage:
        if receipt.state == CoverageState.NOT_RUN:
            assert receipt.scope in compact
    assert scan.model_dump_json() == original


def test_verbose_coverage_keeps_every_reason() -> None:
    """The detailed report must explain why each imported source is absent."""
    scan = import_email(None, _FIXTURES / "delivery.json")
    detail = _collectors(scan, verbosity=3)
    assert detail.count("not_run") == 7
    assert detail.count("No response") == 2
    assert "-vvv" not in detail


def test_coverage_keeps_failures_partial_and_required_receipts() -> None:
    """Exercise future required collectors that the saved delivery fixture lacks."""
    scan = import_email(None, _FIXTURES / "delivery.eml")
    missing = CoverageReceipt(
        collector="source", scope="Required", state=CoverageState.NOT_RUN, reason="Missing"
    )
    failed = missing.model_copy(update={"state": CoverageState.FAILED, "reason": "Error"})
    blocked = scan.coverage[-1].model_copy(
        update={"failure_category": FailureCategory.TARGET_SCAN_FAILED, "reason": "Blocked"}
    )
    coverage = (*scan.coverage, missing, failed, blocked)
    compact = _collectors(scan.model_copy(update={"coverage": coverage}))
    assert "partial" in compact
    assert "failed" in compact
    assert "Missing" in compact
    assert "Blocked" in compact
    assert "8 not run" in compact


def test_delivery_score_list_uses_canonical_scope_and_status(tmp_path: Path) -> None:
    """The summary must not hide an ungraded delivery alongside a graded one."""
    first = json.loads((_FIXTURES / "delivery.json").read_bytes())["local"]
    second = {
        "run_id": "e" * 32,
        "transport": {**first["transport"], "group": None},
        "author_domain": "qureddy.test",
    }
    path = tmp_path / "deliveries.json"
    path.write_text(json.dumps({"deliveries": [first, second]}), encoding="utf-8")
    result = import_email(None, path)
    stream = StringIO()
    render_rich4(result, stream)
    scores = " ".join(stream.getvalue().split()).partition("Delivery QuScores")[2]
    assert len(result.summary.delivery_scores) == 2
    for score in result.summary.delivery_scores.values():
        assert score.scope in scores
        assert score.status in scores
        if score.score is not None:
            assert str(score.score) in scores
