# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""ScanResult → text projections and optional checked report → single file or bundle.

Bundle reports consume the exact CBOM bytes staged alongside them (#1522).
"""

from __future__ import annotations

import io
import os
import shutil
import sys
import tempfile
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path
from typing import IO

from qureddy.cli._bundle import managed_names, publish_bundle
from qureddy.cli._errors import EXIT_INTERNAL_ERROR, EXIT_LOCAL_DEPENDENCY, EXIT_USAGE, _fail
from qureddy.core.models import OutputFormat, ScanResult, Severity
from qureddy.output.cbom import build_cbom_payload, render_cbom, render_cbom_payload
from qureddy.output.json import render_json
from qureddy.output.jsonl import render_jsonl
from qureddy.output.markdown import render_cbom_markdown, render_markdown
from qureddy.output.nuclei_jsonl import render_nuclei_jsonl
from qureddy.output.ocsf import render_ocsf
from qureddy.output.rich4 import render_rich4
from qureddy.output.sarif import render_sarif


class _ReportBuffer(io.StringIO):
    """Keep text or binary report bytes private until rendering succeeds."""

    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = path
        self._binary = io.BytesIO()

    @property
    def buffer(self) -> io.BytesIO:
        """Expose the byte stream through the read-only text stream interface."""
        return self._binary

    def content(self) -> bytes:
        """Preserve binary PDFs and the CSV writer's CRLF even on Windows."""
        return self.buffer.getvalue() or self.getvalue().encode("utf-8")

    def close(self) -> None:
        self.buffer.close()
        super().close()


def _open_output_file(output: Path | None) -> _ReportBuffer | None:
    """Open the ``--output`` destination for writing; return None when unset.

    A path that cannot be opened is a usage error (exit 4), reported before any
    scan work — the same failure contract as ``--log`` in ``scan.py``. The
    caller owns the returned stream and closes it.

    Issue #1513: return a StringIO buffer instead of truncating the file. The
    caller writes to the buffer; ``_commit_output`` atomically replaces the
    destination only after a successful render.
    """
    if output is None:
        return None
    # Validate the destination is writable without truncating.
    try:
        if output.exists() and not output.is_file():
            _fail(f"--output must be a regular file: {output}", EXIT_USAGE)
        parent = output.parent
        if not parent.exists():
            parent.mkdir(parents=True, exist_ok=True)
        # Touch a temp file in the parent to validate write permission.
        with tempfile.NamedTemporaryFile(dir=parent, delete=True):
            pass
    except OSError as exc:
        _fail(f"cannot write --output file {output}: {exc.strerror or exc}", EXIT_USAGE)
    return _ReportBuffer(output)


def _commit_output(stream: IO[str] | None) -> None:
    """Atomically write the buffered output to the destination file.

    Issue #1513: preserve previous reports when scan or render fails. Write to
    a temporary file beside the destination, then rename on success.
    """
    if not isinstance(stream, _ReportBuffer):
        return
    output = stream.path
    temp_fd = None
    temp_path: Path | None = None
    try:
        temp_fd, temp_name = tempfile.mkstemp(prefix=".qureddy-", suffix=".tmp", dir=output.parent)
        temp_path = Path(temp_name)
        with os.fdopen(temp_fd, "wb") as f:
            temp_fd = None  # Ownership transferred to context manager
            f.write(stream.content())
        temp_path.replace(output)
        temp_path = None  # Successfully replaced
    except OSError as exc:
        _fail(
            f"cannot write --output file {output}: {exc.strerror or exc}",
            EXIT_INTERNAL_ERROR,
        )
    finally:
        if temp_fd is not None:
            os.close(temp_fd)
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def _prepare_output_dir(output_dir: Path | None, output: Path | None) -> None:
    """Validate and create a bundle directory before scan work begins."""
    if output_dir is None:
        return
    if output is not None:
        _fail("--output and --output-dir cannot be used together", EXIT_USAGE)
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        _fail(f"cannot create --output-dir {output_dir}: {exc.strerror or exc}", EXIT_USAGE)


def prepare_output(output_dir: Path | None, output: Path | None) -> IO[str] | None:
    """Prepare output destination and return the stream (caller owns it).

    Validates --output-dir, creates directories as needed, and opens the
    --output file buffer. The two options are mutually exclusive.
    """
    _prepare_output_dir(output_dir, output)
    return _open_output_file(output)


def managed_output(
    output_dir: Path | None, output: Path | None
) -> AbstractContextManager[IO[str] | None]:
    """Close owned buffers on every exit. Callers commit only successful renders."""
    stream = prepare_output(output_dir, output)
    return nullcontext() if stream is None else stream


def _validate_destinations(
    output_dir: Path, files: dict[str, bytes], protected_inputs: tuple[os.stat_result, ...]
) -> None:
    """Check all replacements and stale files, including aliases of redirected stdin."""
    for name in managed_names(files):
        dest = output_dir / name
        if dest.is_symlink() or (dest.exists() and not dest.is_file()):
            _fail(f"expected regular file for bundle output {dest}", EXIT_USAGE)
        protect_inputs(dest, protected_inputs)


def protect_inputs(destination: Path, inputs: tuple[os.stat_result, ...]) -> None:
    """Check named files, aliases and redirected input before replacing an artifact."""
    if inputs and destination.exists():
        output = destination.stat()
        if any(os.path.samestat(output, item) for item in inputs):
            _fail("output must differ from the input files", EXIT_USAGE)


def _render_bundle(
    result: ScanResult,
    output_dir: Path,
    *,
    reproducible: bool,
    compact: bool,
    output_format: OutputFormat = OutputFormat.RICH4,
    protected_inputs: tuple[os.stat_result, ...] = (),
) -> None:
    """Validate paths before staging. Publish the manifest last and roll back on failure."""
    projections = _render_projection_files(result, reproducible=reproducible, compact=compact)
    files = {name: text.encode("utf-8") for name, text in projections.items()}
    _validate_destinations(output_dir, files, protected_inputs)
    if report := default_report_path(output_format):
        with _ReportBuffer(output_dir / report) as stream:
            _render_document(result, output_format, stream, cbom=files["scan.cdx.json"])
            files[report.name] = stream.content()
    publish_bundle(output_dir, files)


def _render_projection_files(
    result: ScanResult, *, reproducible: bool, compact: bool
) -> dict[str, str]:
    """Render every bundle projection from one canonical result."""
    from qureddy.output.csv_prisma import render_prisma_csv  # noqa: PLC0415

    json_stream = io.StringIO()
    cbom_stream = io.StringIO()
    jsonl_stream = io.StringIO()
    rich_stream = io.StringIO()
    markdown_stream = io.StringIO()
    csv_stream = io.StringIO()
    render_json(result, json_stream, compact=compact)
    cbom_payload = build_cbom_payload(result, reproducible=reproducible)
    render_cbom_payload(cbom_payload, cbom_stream, compact=compact)
    render_jsonl(result, jsonl_stream, include_summary=True)
    # Bundles are persisted evidence, so retain the full Rich4 detail sections
    # instead of the concise terminal view used by the default CLI invocation.
    render_rich4(result, rich_stream, verbosity=3)
    render_markdown(result, markdown_stream)
    render_prisma_csv(result, csv_stream)
    cbom_markdown = io.StringIO()
    render_cbom_markdown(cbom_payload, cbom_markdown)
    files = {
        "scan.json": json_stream.getvalue(),
        "scan.cdx.json": cbom_stream.getvalue(),
        "scan.jsonl": jsonl_stream.getvalue(),
        "scan.rich.txt": rich_stream.getvalue(),
        "scan.md": markdown_stream.getvalue(),
        "cbom.md": cbom_markdown.getvalue(),
        "scan.csv": csv_stream.getvalue(),
    }
    certificate_pem = _certificate_text(result)
    if certificate_pem is not None:
        files["certificate.pem"] = certificate_pem
    return files


def _certificate_text(result: ScanResult) -> str | None:
    """Keep every observed certificate in its source order."""
    pems = [item.certificate_pem for item in result.evidence if item.certificate_pem]
    return _join_pems(pems if result.target.scheme in {"tls", "cert"} else pems[:1])


def _join_pems(pems: list[str]) -> str | None:
    """Separate presented certificate blocks with exactly one newline."""
    return "\n".join(pems) + "\n" if pems else None


def default_report_path(fmt: OutputFormat) -> Path | None:
    """Return the implicit file destination shared by report commands."""
    if fmt in (OutputFormat.PDF, OutputFormat.HTML):
        return Path(f"report.{fmt.value}")
    return None


def _render(
    result: ScanResult,
    output_format: OutputFormat,
    verbose: int,
    *,
    reproducible: bool = False,
    compact: bool = False,
    min_severity: Severity | None = None,
    stream: IO[str] | None = None,
    output_dir: Path | None = None,
    protected_inputs: tuple[os.stat_result, ...] = (),
) -> None:
    """Route one canonical report. Severity filtering applies only to terminal views."""
    if output_dir is not None:
        _render_bundle(
            result,
            output_dir,
            reproducible=reproducible,
            compact=compact,
            output_format=output_format,
            protected_inputs=protected_inputs,
        )
        return
    if output_format in (OutputFormat.PDF, OutputFormat.HTML):
        _render_document(result, output_format, stream)
        return
    target = stream if stream is not None else sys.stdout
    if output_format in (OutputFormat.RICH, OutputFormat.RICH4):
        if output_format is OutputFormat.RICH:
            print("warning: --format rich is an alias for --format rich4", file=sys.stderr)
        render_rich4(result, target, verbosity=verbose, min_severity=min_severity)
    else:
        _render_data(result, output_format, target, reproducible=reproducible, compact=compact)


def _render_data(
    result: ScanResult,
    output_format: OutputFormat,
    target: IO[str],
    *,
    reproducible: bool,
    compact: bool,
) -> None:
    """Machine reports always preserve the complete evidence set."""
    if output_format is OutputFormat.JSON:
        render_json(result, target, compact=compact)
    elif output_format is OutputFormat.CBOM:
        render_cbom(result, target, reproducible=reproducible, compact=compact)
    elif output_format is OutputFormat.JSONL:
        render_jsonl(result, target)
    elif output_format is OutputFormat.NUCLEI:
        render_nuclei_jsonl(result, target)
    elif output_format is OutputFormat.MARKDOWN:
        render_markdown(result, target)
    elif output_format is OutputFormat.CSV:
        from qureddy.output.csv_prisma import render_prisma_csv  # noqa: PLC0415

        render_prisma_csv(result, target)
    elif output_format is OutputFormat.SARIF:
        render_sarif(result, target)
    elif output_format is OutputFormat.OCSF:
        render_ocsf(result, target)


def _render_document(
    result: ScanResult, fmt: OutputFormat, stream: IO[str] | None, *, cbom: bytes | None = None
) -> None:
    """Use the same atomic output path for both explicit and implicit destinations."""
    from qureddy.output.html import render_html  # noqa: PLC0415
    from qureddy.output.pdf import render_pdf  # noqa: PLC0415

    if shutil.which("breachsafe-pdf") is None:
        _fail("breachsafe-pdf is required for PDF and HTML output", EXIT_LOCAL_DEPENDENCY)
    implicit = _open_output_file(default_report_path(fmt)) if stream is None else None
    target = implicit if implicit is not None else stream
    try:
        if fmt is OutputFormat.PDF:
            render_pdf(result, target, cbom=cbom)
        else:
            render_html(result, target, cbom=cbom)
        if implicit is not None:
            _commit_output(implicit)
            print(f"Writing {implicit.path}", file=sys.stderr)
    except RuntimeError, OSError, UnicodeError:
        # Converter stderr may contain private receipt details.
        _fail(f"could not render {fmt.value} with breachsafe-pdf", EXIT_INTERNAL_ERROR)
    finally:
        if implicit is not None:
            implicit.close()
