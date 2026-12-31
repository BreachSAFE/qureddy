# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Compare actual email report projections with one canonical, offline assessment."""

from __future__ import annotations

import csv
import json
import shutil
import subprocess
from io import BytesIO, StringIO
from pathlib import Path

import pytest

from qureddy.output.cbom import render_cbom
from qureddy.output.csv_prisma import render_prisma_csv
from qureddy.output.email_document import validate_report_header, visible_html_text
from qureddy.output.html import render_html
from qureddy.output.pdf import render_pdf
from qureddy.scanners.email.report import import_email
from tests.test_email_dns_uncertainty import _scan as _policy_scan

_EMAIL = Path(__file__).parent / "fixtures/email"


def _combined(tmp_path: Path) -> Path:
    profile = json.loads((_EMAIL / "profiles/qureddy.test.json").read_bytes())
    profile["local"] = json.loads((_EMAIL / "delivery.json").read_bytes())["local"]
    path = tmp_path / "combined.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    return path


def test_cbom_preserves_secondary_assessment_and_display(tmp_path: Path) -> None:
    scan = import_email(None, _combined(tmp_path))
    output = StringIO()
    render_cbom(scan, output)
    props = {p["name"]: p["value"] for p in json.loads(output.getvalue())["metadata"]["properties"]}
    policy = scan.summary.policy_score
    assert policy is not None
    assert scan.summary.quscore_reason == "Saved evidence. DNS policy assessed separately."
    assert props["qureddy:scan.quscore"] == "725"
    assert json.loads(props["qureddy:email.policy_score"]) == policy.model_dump(mode="json")
    action = props["qureddy:scan.display.evaluation.recommended_action"]
    assert "DNS policy 750 (A)" in action
    assert "No domain grade" not in action


@pytest.mark.parametrize("state", ["error", "redirect"])
def test_provisional_reason_and_advice_stay_separate(tmp_path: Path, state: str) -> None:
    """A provisional card requires the subtotal even if its reason repeats that number."""
    scan = _policy_scan(tmp_path, state)
    output = StringIO()
    render_cbom(scan, output)
    props = {p["name"]: p["value"] for p in json.loads(output.getvalue())["metadata"]["properties"]}
    reason = props["qureddy:scan.quscore_reason"]
    assert reason == scan.summary.quscore_reason
    assert scan.summary.interpretation
    action = scan.summary.interpretation.recommended_action
    assert props["qureddy:scan.recommended_action"] == action
    html = StringIO()
    render_html(scan, html)
    header = " ".join(visible_html_text(html.getvalue()).split())
    assert "QUSCORE™ 525 Policy · Provisional" in header
    assert reason in header
    assert action in header
    validate_report_header(scan, header)
    for replacement in ("Ungraded", "526", "525 D", ""):
        with pytest.raises(RuntimeError):
            validate_report_header(scan, header.replace("525", replacement, 1))
    with pytest.raises(RuntimeError):
        validate_report_header(scan, header.replace(reason, f"{reason} {action}"))


def test_csv_preserves_the_breakdown_for_each_subject(tmp_path: Path) -> None:
    scan = import_email(None, _combined(tmp_path))
    output = StringIO()
    render_prisma_csv(scan, output)
    rows = list(csv.DictReader(StringIO(output.getvalue())))
    assert len(rows) == len(scan.findings)
    for row, finding in zip(rows, scan.findings, strict=True):
        assert len(row) == 140
        assert "No domain grade" not in row["quscore_reason"]
        fields = scan.quscore_metadata_for(finding)
        assert row["quscore_score"] == str(fields["quscore"])
        for key in ("quscore_smtp_tls_points", "quscore_signature_points", "quscore_dkim_points"):
            if key in fields:
                assert f"{key}:{fields[key]}" in row["Description"]
            else:
                assert key not in row["Description"]


@pytest.mark.skipif(
    not shutil.which("breachsafe-pdf") or not shutil.which("pdftotext"),
    reason="requires the external converter and PDF text extractor",
)
def test_combined_document_cards_include_both_scores(tmp_path: Path) -> None:
    scan = import_email(None, _combined(tmp_path))
    html, pdf = StringIO(), BytesIO()
    render_html(scan, html)
    render_pdf(scan, pdf)
    executable = shutil.which("pdftotext")
    assert executable
    text = subprocess.run(  # noqa: S603 - resolved extractor, fixed arguments, test document.
        [executable, "-raw", "-f", "1", "-l", "1", "-", "-"],
        input=pdf.getvalue(),
        capture_output=True,
        check=True,
        timeout=15,
    ).stdout.decode()
    for body in (visible_html_text(html.getvalue()), text):
        header = " ".join(body.split())
        # Poppler's raw mode joins words in the large grade and wrapped labels.
        compact = "".join(header.split())
        assert "725B" in compact
        assert "DNSpolicy750(A)" in compact
        with pytest.raises(RuntimeError):
            validate_report_header(scan, header.replace("750", "700"))
