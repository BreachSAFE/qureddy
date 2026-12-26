# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Real loopback runs → converter input → visible HTML and PDF text."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from qureddy.output.document import convert_cbom
from qureddy.output.email_document import visible_html_text
from qureddy.scanners.common.dns_resolver import configured_resolver


def _documents(bundle: Path) -> tuple[str, str]:
    """Normalize page breaks and whitespace without inspecting hidden HTML metadata."""
    binary = shutil.which("pdftotext")
    if not binary:
        pytest.skip("PDF comparison requires pdftotext")
    pdf = subprocess.run(  # noqa: S603 -- resolved Poppler binary and local document
        [binary, "-raw", str(bundle / "report.pdf"), "-"],
        capture_output=True,
        check=True,
        text=True,
        timeout=15,
    )
    html = visible_html_text((bundle / "report.html").read_text(encoding="utf-8"))
    return " ".join(html.split()), " ".join(pdf.stdout.split())


def test_dns_document_detail(tmp_path: Path) -> None:
    """A partial grade still shows measured controls, including measured zeros."""
    domain = "qureddy.test"
    if configured_resolver(domain) is None or not shutil.which("breachsafe-pdf"):
        pytest.skip("Requires the configured loopback DNS service and document converter")
    bundle = tmp_path / "dns"
    cmd = [sys.executable, "-m", "qureddy", "scan", "dns", domain, "--output-dir", str(bundle)]
    cmd.extend(["--format", "html", "--format", "pdf"])
    subprocess.run(  # noqa: S603 -- installed CLI and configured loopback domain
        cmd, check=True, stdin=subprocess.DEVNULL, capture_output=True, timeout=90
    )
    scan = json.loads((bundle / "scan.json").read_text(encoding="utf-8"))
    score = scan["summary"]["quscore"]
    assert score["factors"]
    for text in _documents(bundle):
        _dns_text(text, scan)


def _dns_text(text: str, scan: dict[str, Any]) -> None:
    """The direct publication subtotal and full budget must remain distinguishable."""
    score = scan["summary"]["quscore"]
    _dns_scope(text, score)
    for row in score["factors"]:
        assert f"{row['factor']} {row['points']}" in text
    for item in scan["coverage"]:
        if item["reason"]:
            assert item["reason"] in text
    assert ("Ungraded" in text) == (score["score"] is None)


def _dns_scope(text: str, score: dict[str, Any]) -> None:
    """Both rendered formats must carry the model's scope and completeness."""
    total = (
        f"{score['units']} measured units · full budget {score['budget']}"
        if score["gaps"]
        else f"{score['units']} of {score['budget']} policy units"
    )
    assert total in text
    assert f"DIRECT PUBLICATION {score['publication']}" in text
    assert f"COVERAGE {score['coverage']}" in text
    assert f"QUANTUM READINESS {score['readiness_scope']}" in text
    assert "READINESS unknown" not in text


def test_signature_detail(loopback_bundle: Path, tmp_path: Path) -> None:
    """The shared document path preserves the scanner's signing observations."""
    if not shutil.which("breachsafe-pdf"):
        pytest.skip("Requires the document converter")
    cbom = (loopback_bundle / "scan.cdx.json").read_bytes()
    scan = json.loads((loopback_bundle / "scan.json").read_bytes())
    descriptions = {row["description"] for row in scan["summary"]["signature_exposure"]}
    assert descriptions
    (tmp_path / "report.html").write_bytes(convert_cbom(cbom, html=True))
    (tmp_path / "report.pdf").write_bytes(convert_cbom(cbom, html=False))
    for text in _documents(tmp_path):
        for description in descriptions:
            assert description in text
