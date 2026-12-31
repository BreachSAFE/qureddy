# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Saved mail → mocked converter and extractor → validated output or unchanged file.

The optional document tools are absent on some test hosts. Exercise the same
headers observed in the previous and corrected converters without launching them.
"""

from __future__ import annotations

import io
import subprocess
from datetime import UTC
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from qureddy import __version__
from qureddy.cli import app
from qureddy.output.html import render_html
from qureddy.output.pdf import render_pdf
from qureddy.scanners.email.report import import_email
from tests.test_output import _build_result

_RECEIPT = Path(__file__).parent / "fixtures/email/delivery.json"
_PDF = b"%PDF-1.7\n%%EOF\n"
_BRAND = "BREACHSAFE QUANTUM THREAT EXPOSURE REPORT QuReddy"
_TITLE = f"QuReddy v{__version__}"
_ASSESSMENT = (
    "EMAIL SECURITY One encrypted SMTP hop used hybrid key exchange. "
    "Saved DKIM result (pass). Domain readiness is unknown. Saved evidence. No domain grade."
)
_TARGET = "EMAIL email://qureddy.test"
_SCORE = "QUSCORE™ 725 B Delivery · Limited 300 850"
_CONTEXT = (
    "RECOMMENDED ACTION Saved delivery only. No domain grade. "
    "Collect the SMTP peer certificate check for this hop. Overall hygiene is unknown."
)
_STATE = "READINESS unknown"
_HEADER = (
    f"{_BRAND} {_TARGET} {_TITLE} {_ASSESSMENT} {_SCORE} {_STATE} NIST INVENTORY 0, 3 {_CONTEXT}"
)


def _output(content: bytes) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(["converter"], 0, content, b"private-marker")


def _html(text: str) -> bytes:
    return f"<html><body>{text}<p>Findings {_TARGET}</p></body></html>".encode()


@pytest.mark.parametrize("fmt", ["html", "pdf"])
@pytest.mark.parametrize(
    "header",
    [
        "QuReddy Report v0.10.3 TARGET QUSCORE™ NIST LEVEL 3 PQC Ready",
        _HEADER.replace(_TITLE, _TITLE + "0"),
        _HEADER.replace(_TARGET, "EMAIL"),
        _HEADER.replace(_TARGET, _TARGET + ".invalid"),
        _HEADER.replace(_TARGET, "EMAIL qureddy.test"),
        _HEADER.replace(_SCORE, "QUSCORE™ Unknown"),
        _HEADER.replace(_SCORE, "QUSCORE™ Ungraded"),
        _HEADER.replace("725 B", "726 B"),
        _HEADER.replace("725 B", "725 A"),
        _HEADER.replace("Saved delivery only.", "Domain assessment."),
        _HEADER.replace("No domain grade.", ""),
        _HEADER.replace(_CONTEXT, ""),
        _HEADER.replace(_SCORE, ""),
        _HEADER.replace("Delivery · Limited", "Policy · Limited"),
        _HEADER.replace("Delivery · Limited", "Delivery · Provisional"),
        _HEADER.replace(_STATE, "READINESS quantum_safe"),
        _HEADER.replace(_STATE, ""),
        _HEADER.replace("0, 3", "3"),
        _HEADER.replace("0, 3", "0, 5"),
        _HEADER + " PQC Ready",
        _HEADER + " Not Protected",
        _HEADER + " CWE EXPOSURE None detected Limited PQC",
        _HEADER + " CWE EXPOSURE None detected QUSCORE™ 98 A",
        _HEADER + " HIGHEST SEVERITY Info READINESS quantum_vulnerable",
        _HEADER + " QUSCORE™ 98 A",
        _HEADER + " READINESS quantum_vulnerable",
    ],
)
def test_invalid_header_preserves_existing_file(tmp_path: Path, fmt: str, header: str) -> None:
    """Valid file signatures cannot justify publishing a wrong target or domain verdict."""
    destination = tmp_path / f"delivery.{fmt}"
    destination.write_bytes(b"previous")
    args = [
        "scan",
        "email",
        str(_RECEIPT),
        "--deterministic",
        "--format",
        fmt,
        "-o",
        str(destination),
    ]
    outputs = (
        [_output(_html(header))]
        if fmt == "html"
        else [_output(_PDF), _output(f"{header} Findings {_TARGET}".encode())]
    )
    with (
        patch("qureddy.cli._render.shutil.which", return_value="breachsafe-pdf"),
        patch("subprocess.run", side_effect=outputs),
    ):
        run = CliRunner().invoke(app, args)
    assert run.exit_code == 70, run.output
    assert not run.stdout
    assert "private-marker" not in run.stderr
    assert destination.read_bytes() == b"previous"


@pytest.mark.parametrize(
    "hidden",
    [
        f"<!-- {_TARGET} -->",
        f'<div data-heading="{_TARGET}"></div>',
        f"<style>{_TARGET}</style>",
        f"<script>{_TARGET}</script>",
        f"<title>{_TARGET}</title>",
        f"<template><p>{_TARGET}</p></template>",
        f"<div hidden><p>{_TARGET}</p></div>",
        f'<p style="display: none">{_TARGET}</p>',
        f'<p style="visibility:hidden">{_TARGET}</p>',
        f'<style>.mask {{display:none}}</style><p class="mask">{_TARGET}</p>',
    ],
)
def test_hidden_target_cannot_repair_empty_card(hidden: str) -> None:
    """Hidden DOM content must not qualify as the visible target."""
    scan = import_email("qureddy.test", _RECEIPT)
    stream = io.StringIO()
    with (
        patch("subprocess.run", return_value=_output(_html(_HEADER.replace(_TARGET, hidden)))),
        pytest.raises(RuntimeError, match="email report header"),
    ):
        render_html(scan, stream, reproducible=True)
    assert not stream.getvalue()


@pytest.mark.parametrize(
    "failure",
    [
        FileNotFoundError("private-marker"),
        subprocess.TimeoutExpired("pdftotext", 10, stderr=b"private-marker"),
        subprocess.CalledProcessError(1, "pdftotext", stderr=b"private-marker"),
        _output(b"private-marker\xff"),
    ],
)
def test_extractor_failure_leaves_no_default_pdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: object
) -> None:
    """Missing or failed text extraction must not leak stderr or commit unchecked bytes."""
    monkeypatch.chdir(tmp_path)
    with (
        patch("qureddy.cli._render.shutil.which", return_value="breachsafe-pdf"),
        patch("subprocess.run", side_effect=[_output(_PDF), failure]),
    ):
        run = CliRunner().invoke(app, ["scan", "email", str(_RECEIPT), "--format", "pdf"])
    assert run.exit_code == 70, run.output
    assert not run.stdout
    assert "private-marker" not in run.stderr
    assert not (tmp_path / "report.pdf").exists()


def test_pdf_reads_first_page_in_raw_order_without_a_sidecar() -> None:
    """Accept the converter's compacted explanation and a different column order."""
    scan = import_email("qureddy.test", _RECEIPT)
    stream = io.BytesIO()
    stamp = scan.scan.completed_at.astimezone(UTC)
    text = (
        f"{_BRAND}\n{_TARGET}\n{stamp:%Y-%m-%d %H:%M} UTC · {_TITLE}\n{_ASSESSMENT}\n"
        f"{_STATE}\nNIST INVENTORY\n0, 3\n{_SCORE}\n"
        f"{_CONTEXT.replace(' ', '')}\nFindings\nNone detected"
    )
    with patch("subprocess.run", side_effect=[_output(_PDF), _output(text.encode())]) as command:
        render_pdf(scan, stream)
    assert stream.getvalue() == _PDF
    extract = command.call_args
    assert extract.args[0] == ["pdftotext", "-raw", "-f", "1", "-l", "1", "-enc", "UTF-8", "-", "-"]
    assert extract.kwargs["input"] == _PDF
    assert extract.kwargs["stderr"] == subprocess.DEVNULL
    assert 0 < extract.kwargs["timeout"] <= 30
    assert extract.kwargs["check"]


def test_html_uses_the_result_version_and_locator(tmp_path: Path) -> None:
    """A different email target and scanner build must not be compared to the example."""
    source = tmp_path / "other.json"
    source.write_text('{"postmaster":{"domain":"other.test","daily":[]}}')
    scan = import_email("other.test", source)
    metadata = scan.scan.model_copy(update={"scanner_version": "12.34.56+local"})
    scan = scan.model_copy(update={"scan": metadata})
    stamp = scan.scan.completed_at.astimezone(UTC)
    text = (
        f"<header>{_BRAND}</header><p>EMAIL</p><p>email://other.test</p>"
        f"<p>{stamp:%Y-%m-%d %H:%M} UTC · QuReddy v12.34.56+local</p>"
        "<p>EMAIL SECURITY Postmaster data cannot establish protection of a delivery. "
        "Domain readiness is unknown.</p>"
        "<p>QUSCORE&trade;</p><p>Ungraded</p><p>Provider · Insufficient</p>"
        "<p>Insufficient measurements for a numeric grade. No domain grade.</p>"
        "<p>READINESS</p><p>unknown</p><p>NIST INVENTORY</p><p>Unreported</p>"
        "<p>RECOMMENDED ACTION Supply a Postmaster report with measurements for the "
        "requested dates. Overall hygiene is unknown.</p>"
    )
    html = _html(text)
    output = io.StringIO()
    with patch("subprocess.run", return_value=_output(html)):
        render_html(scan, output)
    assert output.getvalue().encode() == html


def test_other_scanners_do_not_require_an_email_header_or_pdftotext() -> None:
    """Keep the document tools and card contract unchanged outside the email path."""
    scan = _build_result()
    html, pdf = io.StringIO(), io.BytesIO()
    with patch("subprocess.run", side_effect=[_output(b"<html>other</html>"), _output(_PDF)]):
        render_html(scan, html)
        render_pdf(scan, pdf)
    assert html.getvalue() == "<html>other</html>"
    assert pdf.getvalue() == _PDF


@pytest.mark.parametrize("content", [b"", b"converter diagnostics", b"\xff<html>"])
def test_invalid_html_output_is_never_written(content: bytes) -> None:
    stream = io.StringIO()
    with (
        patch("subprocess.run", return_value=_output(content)),
        pytest.raises((RuntimeError, UnicodeError)),
    ):
        render_html(_build_result(), stream)
    assert not stream.getvalue()


@pytest.mark.parametrize("mode", ["wb", "wb+", "w"])
def test_pdf_streams_preserve_binary_content(tmp_path: Path, mode: str) -> None:
    """Buffered files and text wrappers must preserve the original converter bytes."""
    path = tmp_path / "report.pdf"
    raw = b"%PDF-1.7\n%\xff\x80\n%%EOF\n"
    with patch("subprocess.run", return_value=_output(raw)), path.open(mode) as stream:
        render_pdf(_build_result(), stream)
    assert path.read_bytes() == raw


@pytest.mark.parametrize("preexisting", [False, True])
def test_old_converter_cannot_write_beside_the_caller(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, preexisting: bool
) -> None:
    """An incompatible converter can consume -html as a literal destination (#1622)."""
    monkeypatch.chdir(tmp_path)
    stray = tmp_path / "-html"
    if preexisting:
        stray.write_bytes(b"keep")

    def old_converter(
        args: list[str], *, cwd: str, **kwargs: object
    ) -> subprocess.CompletedProcess:
        assert args[1:] == ["-", "-html"]
        (Path(cwd) / args[-1]).write_bytes(b"<html>old</html>")
        return _output(b"")

    with (
        patch("qureddy.cli._render.shutil.which", return_value="breachsafe-pdf"),
        patch("subprocess.run", side_effect=old_converter),
    ):
        run = CliRunner().invoke(app, ["--email", str(_RECEIPT), "--format", "html"])
    assert run.exit_code == 70
    assert not (tmp_path / "report.html").exists()
    assert stray.exists() is preexisting
    if preexisting:
        assert stray.read_bytes() == b"keep"
