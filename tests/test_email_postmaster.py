# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Sanitized v2 wire contract cases. These are not measurements from an account."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.core.email import PostmasterReport
from qureddy.scanners.email.report import import_email

_DOMAIN = "mail.example.test"
_DAY = {"year": 2026, "month": 12, "day": 20}


def _export() -> dict[str, Any]:
    query = {
        "parent": f"domains/{_DOMAIN}",
        "metricDefinitions": [
            {
                "name": "quality",
                "baseMetric": {"standardMetric": "AUTH_SUCCESS_RATE"},
                "filter": 'auth_type="dkim"',
            }
        ],
        "timeQuery": {"dateList": {"dates": [_DAY, dict(_DAY, day=21)]}},
    }
    stat = {
        "name": f"domains/{_DOMAIN}/domainStats/opaque-id",
        "date": _DAY,
        "metric": "quality",
        "value": {"doubleValue": 0.0},
    }
    return {
        "domain": _DOMAIN,
        "request": query,
        "pages": [{"domainStats": [stat]}],
        "compliance": {
            "name": f"domains/{_DOMAIN}/complianceStatus",
            "complianceData": {
                "domainId": "example.test",
                "rowData": [
                    {"requirement": "DKIM", "status": {"status": "COMPLIANT"}},
                ],
            },
        },
    }


def _path(root: Path, data: dict[str, Any]) -> Path:
    path = root / "receipt.json"
    path.write_text(json.dumps({"postmaster_v2": data}))
    return path


def test_exact_scope_and_zero(tmp_path: Path) -> None:
    path = _path(tmp_path, _export())
    result = import_email(_DOMAIN, path)
    inferred = import_email(None, path)
    assert inferred.target == result.target
    assert inferred.evidence == result.evidence
    google = result.evidence[0].email
    assert isinstance(google, PostmasterReport)
    assert google.parent_only == "example.test"
    assert google.compliance is None
    assert google.missing == 1
    assert google.daily
    assert google.daily[0].rate == 0.0
    assert [r.state.value for r in result.coverage] == ["not_run", "partial", "partial"]
    assert "opaque-id" not in result.model_dump_json()


def test_complete_pages_and_subdomain(tmp_path: Path) -> None:
    data = _export()
    data["compliance"]["subdomainComplianceData"] = {
        "domainId": _DOMAIN,
        "rowData": [{"requirement": "DKIM", "status": {"status": "NEEDS_WORK"}}],
    }
    data["request"]["timeQuery"] = {
        "dateRanges": {"dateRanges": [{"start": _DAY, "end": dict(_DAY, day=21)}]}
    }
    data["pages"][0]["nextPageToken"] = "private-marker"
    data["pages"].append(
        {
            "domainStats": [
                {"date": dict(_DAY, day=21), "metric": "quality", "value": {"floatValue": 0.98}}
            ]
        }
    )
    scan = import_email(_DOMAIN, _path(tmp_path, data))
    google = scan.evidence[0].email
    assert isinstance(google, PostmasterReport)
    assert google.compliance == {"DKIM": "NEEDS_WORK"}
    assert google.missing == 0
    assert [r.state.value for r in scan.coverage] == ["not_run", "complete", "complete"]
    assert "private-marker" not in scan.model_dump_json()


def test_interrupted_query(tmp_path: Path) -> None:
    data = _export()
    data["daily_error"] = 503
    scan = import_email(_DOMAIN, _path(tmp_path, data))
    assert scan.coverage[-1].state.value == "partial"
    assert scan.coverage[-1].reason == "Provider HTTP 503"


@pytest.mark.parametrize(
    "case", ["domain", "metric", "date", "count", "duplicate", "overall", "token", "type"]
)
def test_boundaries(tmp_path: Path, case: str) -> None:
    data = _export()
    page = data["pages"][0]
    row = page["domainStats"][0]
    if case == "domain":
        data["request"]["parent"] = "domains/other.test"
    elif case == "metric":
        row["metric"] = "private-marker"
    elif case == "date":
        row["date"] = dict(_DAY, day=22)
    elif case == "count":
        row["value"] = {"intValue": "1"}
    elif case == "type":
        row["value"] = {"doubleValue": "0.5"}
    elif case == "overall":
        data["request"]["aggregationGranularity"] = "OVERALL"
    elif case == "token":
        page["nextPageToken"] = "private-marker"
        data["pages"].append({"nextPageToken": "private-marker"})
    else:
        page["domainStats"].append(row)
    result = CliRunner().invoke(
        app, ["scan", "email", _DOMAIN, "--evidence", str(_path(tmp_path, data))]
    )
    assert result.exit_code == 4
    assert not result.stdout
    assert "private-marker" not in result.stderr
