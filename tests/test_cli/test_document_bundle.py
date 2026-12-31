# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""#1522: one CBOM → checked report → complete bundle or restored prior run."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
import typer
from typer.testing import CliRunner

from qureddy.cli import app
from qureddy.cli._render import _render
from qureddy.core.models import OutputFormat
from tests._cbom_fixtures import _build_result

_PDF = b"%PDF-1.7\r\n%\xff\x80\r\n%%EOF\r\n"
_HTML = "<html><body>QuScore™</body></html>\r\n".encode()
_MAIL = Path(__file__).parents[1] / "fixtures/email/delivery.json"


def _converted(data: bytes) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(["converter"], 0, data, b"private-marker")


@pytest.mark.parametrize(
    ("fmt", "data", "flag"),
    [(OutputFormat.PDF, _PDF, "-"), (OutputFormat.HTML, _HTML, "-html")],
)
def test_report_is_derived_from_exact_bundled_cbom(
    tmp_path: Path, fmt: OutputFormat, data: bytes, flag: str
) -> None:
    """The converter receives the selected serialization, including reproducible mode."""
    scan = _build_result()
    stamp = scan.scan.completed_at.strftime("%Y-%m-%dT%H%M%SZ")
    name = f"qureddy-example.com-443-{stamp}.{fmt.value}"
    if fmt is OutputFormat.PDF:
        _seed_pdf(tmp_path, name, b"previous")
    with (
        patch("shutil.which", return_value="breachsafe-pdf"),
        patch("subprocess.run", return_value=_converted(data)) as convert,
    ):
        _render(scan, fmt, 0, output_dir=tmp_path, reproducible=True)
    convert.assert_called_once()
    assert convert.call_args.args[0][1:] == ["-", flag]
    assert convert.call_args.kwargs["input"] == (tmp_path / "scan.cdx.json").read_bytes()
    assert (tmp_path / name).read_bytes() == data
    manifest = json.loads((tmp_path / "manifest.json").read_bytes())
    assert manifest["status"] == "complete"
    assert [entry for entry in manifest["artifacts"] if entry["name"] == name] == [
        {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    ]


def _seed_pdf(folder: Path, name: str = "report.pdf", data: bytes = _PDF) -> None:
    """Restore a previously published report without relying on the current renderer."""
    (folder / name).write_bytes(data)
    entry = {"name": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    manifest = {
        "schema_version": "qureddy.output_bundle.v1",
        "status": "complete",
        "artifacts": [entry],
    }
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")


def test_default_bundle_retires_earlier_pdf_without_converter(tmp_path: Path) -> None:
    _seed_pdf(tmp_path)
    with patch("shutil.which", return_value=None):
        _render(_build_result(), OutputFormat.JSON, 0, output_dir=tmp_path)
    assert not (tmp_path / "report.pdf").exists()
    assert not (tmp_path / "report.html").exists()
    assert json.loads((tmp_path / "manifest.json").read_bytes())["status"] == "complete"


def test_default_bundle_does_not_remove_edited_report(tmp_path: Path) -> None:
    _seed_pdf(tmp_path)
    (tmp_path / "report.pdf").write_bytes(b"private edits")
    with pytest.raises(typer.Exit) as exc:
        _render(_build_result(), OutputFormat.JSON, 0, output_dir=tmp_path)
    assert exc.value.exit_code == 4
    assert (tmp_path / "report.pdf").read_bytes() == b"private edits"
    assert not (tmp_path / "scan.json").exists()


@pytest.mark.parametrize(
    ("binary", "html", "expected"),
    [(None, b"", 3), ("breachsafe-pdf", b"<html>TARGET PQC Ready</html>", 70)],
)
def test_mail_bundle_fails_closed_on_missing_or_contradictory_converter(
    tmp_path: Path, binary: str | None, html: bytes, expected: int
) -> None:
    """An email report must satisfy the same header checks in both output modes."""
    _seed_pdf(tmp_path)
    previous = {f.name: f.read_bytes() for f in tmp_path.iterdir()}
    with (
        patch("shutil.which", return_value=binary),
        patch("subprocess.run", return_value=_converted(html)),
    ):
        result = CliRunner().invoke(
            app,
            [
                "scan",
                "email",
                str(_MAIL),
                "--offline",
                "--format",
                "html",
                "--output-dir",
                str(tmp_path),
            ],
        )
    assert result.exit_code == expected, result.output
    assert not result.stdout
    assert "private-marker" not in result.stderr
    assert {f.name: f.read_bytes() for f in tmp_path.iterdir()} == previous


def test_rejected_pdf_cannot_publish_partial_bundle(tmp_path: Path) -> None:
    with (
        patch("shutil.which", return_value="breachsafe-pdf"),
        patch("subprocess.run", return_value=_converted(b"diagnostics")),
        pytest.raises(typer.Exit) as exc,
    ):
        _render(_build_result(), OutputFormat.PDF, 0, output_dir=tmp_path)
    assert exc.value.exit_code == 70
    assert not list(tmp_path.iterdir())


def test_bundle_report_must_not_replace_input_alias(tmp_path: Path) -> None:
    source = tmp_path / "receipt.json"
    source.write_bytes(_MAIL.read_bytes())
    (tmp_path / "report.pdf").hardlink_to(source)
    with patch("shutil.which", return_value=None), pytest.raises(typer.Exit) as exc:
        _render(
            _build_result(),
            OutputFormat.PDF,
            0,
            output_dir=tmp_path,
            protected_inputs=(source.stat(),),
        )
    assert exc.value.exit_code == 4
    assert (tmp_path / "report.pdf").samefile(source)
    assert not (tmp_path / "manifest.json").exists()


def test_manifest_failure_restores_prior_bundle_last(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reader must never see a complete manifest over a partially replaced set."""
    _seed_pdf(tmp_path)
    (tmp_path / "scan.json").write_bytes(b"old")
    previous = {f.name: f.read_bytes() for f in tmp_path.iterdir()}
    original = Path.replace
    published: list[str] = []

    def replace(path: Path, dest: Path) -> Path:
        if dest.parent == tmp_path:
            published.append(path.name)
            assert not (tmp_path / "manifest.json").exists()
            if path.parent.name.startswith(".qureddy-bundle-") and path.name == "manifest.json":
                assert (tmp_path / "report.html").read_bytes() == _HTML
                assert not (tmp_path / "report.pdf").exists()
                raise OSError(28, "simulated full disk")
        return original(path, dest)

    monkeypatch.setattr(Path, "replace", replace)
    with (
        patch("shutil.which", return_value="breachsafe-pdf"),
        patch("subprocess.run", return_value=_converted(_HTML)),
        pytest.raises(typer.Exit) as exc,
    ):
        _render(_build_result(), OutputFormat.HTML, 0, output_dir=tmp_path)
    assert exc.value.exit_code == 70
    assert published[-1] == "manifest.json"
    assert {f.name: f.read_bytes() for f in tmp_path.iterdir()} == previous
