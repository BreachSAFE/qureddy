# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Two distinct SMTP observations plus policy -> per-finding scores and one run score."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.output.jsonl import render_jsonl
from qureddy.output.nuclei_jsonl import render_nuclei_jsonl
from qureddy.output.ocsf import render_ocsf
from qureddy.output.sarif import render_sarif
from qureddy.scanners.email.report import import_email

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_FIXTURE = Path(__file__).parent / "fixtures/email/delivery.json"


@pytest.fixture
def mixed_capture(tmp_path: Path) -> ScanResult:
    """Replay the lab fixture, varying one group and run ID for the classical observation."""
    hybrid = json.loads(_FIXTURE.read_bytes())["local"]
    classical = json.loads(_FIXTURE.read_bytes())["local"]
    classical["run_id"] = "b" * 32
    classical["transport"]["group"] = "X25519"
    record = {
        "name": "qureddy.test",
        "rrtype": "TXT",
        "source": "lab",
        "observed_at": hybrid["transport"]["utc"],
        "values": [hybrid["policy"]["spf"]],
    }
    path = tmp_path / "mixed.json"
    payload = {"domain": record["name"], "deliveries": [classical, hybrid], "dns": [record]}
    path.write_text(json.dumps(payload), encoding="utf-8")
    return import_email(None, path)


def _expected(scan: ScanResult) -> dict[str, int | None]:
    """Both DKIM and TLS rows belong to the same delivery. DNS receives no numeric grade."""
    groups = {"X25519": 640, "X25519MLKEM768": 725}
    scores = {f.asset_id: groups[f.negotiated_group] for f in scan.findings if f.negotiated_group}
    assert sorted(scores.values()) == [640, 725]
    return {f.id: scores.get(f.asset_id) for f in scan.findings}


def test_prisma_scores_and_tags_bind_to_each_delivery(mixed_capture: ScanResult) -> None:
    out = io.StringIO()
    render_prisma_csv(mixed_capture, out)
    out.seek(0)
    rows = list(csv.DictReader(out))
    assert len(rows[0]) == 140
    expected = _expected(mixed_capture)
    assert {row["finding_id"]: row["quscore_score"] for row in rows} == {
        uid: str(value or "") for uid, value in expected.items()
    }
    for row in rows:
        score = expected[row["finding_id"]]
        assert "No domain grade." in row["quscore_reason"]
        if score is None:
            assert "QuScore:" not in row["Description"]
            assert "Insufficient measurements" in row["quscore_reason"]
        else:
            assert f"QuScore:{score}/{row['quscore_rating']}" in row["Description"]


def test_nuclei_scores_bind_to_each_delivery(mixed_capture: ScanResult) -> None:
    out = io.StringIO()
    render_nuclei_jsonl(mixed_capture, out)
    entries = [json.loads(line)["meta"] for line in out.getvalue().splitlines()]
    actual = {entry["qureddy:finding_id"]: entry.get("qureddy:quscore") for entry in entries}
    assert actual == _expected(mixed_capture)


def test_sarif_distinguishes_each_delivery_from_run_assessment(mixed_capture: ScanResult) -> None:
    out = io.StringIO()
    render_sarif(mixed_capture, out)
    run = json.loads(out.getvalue())["runs"][0]
    assert run["properties"]["qureddy:assessment"]["quscore"] == 640
    entries = [row["properties"] for row in run["results"]]
    assert {entry["finding_id"]: entry.get("quscore") for entry in entries} == _expected(
        mixed_capture
    )


def test_ocsf_scores_bind_to_each_delivery(mixed_capture: ScanResult) -> None:
    out = io.StringIO()
    render_ocsf(mixed_capture, out)
    actual = {}
    for line in out.getvalue().splitlines():
        event = json.loads(line)
        grades = [e["data"] for e in event["enrichments"] if e["type"] == "qureddy_assessment"]
        actual[event["finding_info"]["uid"]] = grades[0].get("quscore") if grades else None
    assert actual == _expected(mixed_capture)


def test_jsonl_retains_each_delivery_and_the_aggregate(mixed_capture: ScanResult) -> None:
    out = io.StringIO()
    render_jsonl(mixed_capture, out)
    *findings, summary = [json.loads(line) for line in out.getvalue().splitlines()]
    assert summary["quscore"]["score"] == 640
    assert (
        summary["delivery_scores"]
        == mixed_capture.summary.model_dump(mode="json")["delivery_scores"]
    )
    entries = [row["info"]["metadata"] for row in findings]
    assert {entry["finding_id"]: entry.get("quscore") for entry in entries} == _expected(
        mixed_capture
    )
