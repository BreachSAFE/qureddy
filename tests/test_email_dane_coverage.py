# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""DNS observations, source trust, and local validation are separate facts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qureddy.core.models import ScanResult
from qureddy.scanners.email.report import import_email

_PROFILE = Path(__file__).parent / "fixtures/email/profiles/qureddy.test.json"


def _replay(tmp_path: Path, variant: str) -> ScanResult:
    profile = json.loads(_PROFILE.read_bytes())
    rows = profile["dns"]
    tlsa = next(row for row in rows if row["rrtype"] == "TLSA")
    if variant == "omitted":
        rows.remove(tlsa)
    elif variant == "txt":
        profile["dns"] = [row for row in rows if row["rrtype"] == "TXT"]
        for row in profile["dns"]:
            row.pop("dnssec")
    elif variant in {"nodata", "nxdomain", "error"}:
        tlsa.update(
            status=variant, dnssec="indeterminate" if variant == "error" else "secure", values=[]
        )
    else:
        tlsa["dnssec"] = variant
    path = tmp_path / "capture.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    result = import_email(None, path)
    return ScanResult.model_validate_json(result.model_dump_json())


def test_txt_only_has_no_dane_result_or_dnssec_verdict(tmp_path: Path) -> None:
    """Absence of a question must not imply that the publisher omitted the record."""
    result = _replay(tmp_path, "txt")
    assert result.summary.interpretation
    facts = result.summary.interpretation.display.evaluation.observed_facts
    assert any("no conclusive source verdict" in row for row in facts)
    assert any("DANE publication · Not assessed" in row and "MX" in row for row in facts)
    assert not any(f.rule_id == "email.dane" for f in result.findings)
    assert next(row for row in result.coverage if row.collector == "DNSSEC").state == "not_run"


@pytest.mark.parametrize(
    ("variant", "expected", "observation"),
    [
        ("secure", "observed", "1 answer"),
        ("insecure", "review", "1 answer"),
        ("indeterminate", "unassessed", "1 answer"),
        ("bogus", "invalid", "1 answer"),
        ("omitted", "unassessed", "1 not supplied"),
        ("error", "unassessed", "1 lookup error"),
        ("nodata", "missing", "1 nodata"),
        ("nxdomain", "missing", "1 nxdomain"),
    ],
)
def test_tlsa_presence_is_distinct_from_trust(
    tmp_path: Path, variant: str, expected: str, observation: str
) -> None:
    """Even a reported bogus answer differs from an absent question or a denial."""
    result = _replay(tmp_path, variant)
    (finding,) = [row for row in result.findings if row.rule_id == "email.dane"]
    assert finding.finding_type == f"email.dane.{expected}"
    assert f"TLSA responses: {observation}." in finding.description
    assert "certificate match unverified" in finding.description
    assert result.summary.quscore
    assert result.summary.quscore.score == (750 if variant == "secure" else 625)
    assert next(row for row in result.coverage if row.collector == "DNSSEC").state == "not_run"


@pytest.mark.parametrize("gap", ["mx", "omitted", "error", "untrusted"])
def test_partial_routes_cannot_prove_missing_dane(tmp_path: Path, gap: str) -> None:
    """An authenticated negative for one host cannot settle an unresolved MX set."""
    profile = json.loads(_PROFILE.read_bytes())
    records = profile["dns"]
    mx = next(row for row in records if row["rrtype"] == "MX")
    tlsa = next(row for row in records if row["rrtype"] == "TLSA")
    tlsa.update(status="nodata", values=[])
    if gap == "mx":
        mx["dnssec"] = "indeterminate"
    else:
        mx["values"].append("20 second.qureddy.test.")
        if gap != "omitted":
            status = "error" if gap == "error" else "nodata"
            records.append(
                {
                    **tlsa,
                    "name": "_25._tcp.second.qureddy.test",
                    "dnssec": "indeterminate",
                    "status": status,
                }
            )
    path = tmp_path / "partial.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    report = import_email(None, path)
    (dane,) = [row for row in report.findings if row.rule_id == "email.dane"]
    assert dane.finding_type == "email.dane.unassessed"
    assert "1 missing" in dane.description
    assert report.summary.quscore
    assert not any(part.source in dane.evidence_ids for part in report.summary.quscore.factors)
