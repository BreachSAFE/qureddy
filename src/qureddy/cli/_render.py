# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""ScanResult → requested projections → private stage → optional bundle manifest.

Bundle reports consume the exact CBOM bytes staged alongside them (#1522).
"""

from __future__ import annotations

import io
import os
import shutil
import sys
import tempfile
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from pathlib import Path
from typing import IO

from qureddy.cli._bundle import REPORT_NAMES, managed_names, publish_bundle
from qureddy.cli._errors import EXIT_INTERNAL_ERROR, EXIT_LOCAL_DEPENDENCY, EXIT_USAGE, _fail
from qureddy.cli._options import DOCUMENT_FORMATS, FormatSelection, SelectedFiles
from qureddy.core.errors import CbomError
from qureddy.core.models import OutputFormat, ScanResult, Severity
from qureddy.output.cbom import build_cbom_payload, render_cbom, render_cbom_payload
from qureddy.output.index import in_wire_order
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
    """Check writability before scanning and buffer output until atomic publication (#1513)."""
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
    output_dir: Path, names: tuple[str, ...], protected_inputs: tuple[os.stat_result, ...]
) -> None:
    """Check all replacements and stale files, including aliases of redirected stdin."""
    for name in names:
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


def _document_inventory(
    result: ScanResult,
    formats: tuple[OutputFormat, ...],
    files: dict[str, bytes],
    *,
    reproducible: bool,
    compact: bool,
) -> bytes | None:
    """Convert the exact same CBOM for both reports, even when CBOM was requested last."""
    if DOCUMENT_FORMATS.isdisjoint(formats):
        return None
    name = REPORT_NAMES[OutputFormat.CBOM]
    if name in files:
        return files[name]
    with io.StringIO() as buffer:
        render_cbom(result, buffer, reproducible=reproducible, compact=compact)
        data = buffer.getvalue().encode("utf-8")
    if OutputFormat.CBOM in formats:
        files[name] = data
    return data


def _render_bundle(
    result: ScanResult,
    output_dir: Path | None,
    *,
    reproducible: bool,
    compact: bool,
    output_format: FormatSelection = OutputFormat.RICH4,
    protected_inputs: tuple[os.stat_result, ...] = (),
    verbose: int = 0,
    min_severity: Severity | None = None,
) -> None:
    """Only --output-dir includes the standard bundle and owns its manifest."""
    selection = (
        output_format
        if isinstance(output_format, SelectedFiles)
        else SelectedFiles((output_format,), None)
    )
    directory = output_dir or selection.directory
    if directory is None:
        _fail("missing output directory", EXIT_USAGE)
    files: dict[str, bytes] = {}
    if output_dir is not None:
        core = _render_projection_files(result, reproducible=reproducible, compact=compact)
        files = {name: text.encode("utf-8") for name, text in core.items()}
    requested = {REPORT_NAMES[fmt]: fmt for fmt in selection.formats}
    names = managed_names(files) if output_dir is not None else tuple(requested)
    _validate_destinations(directory, names, protected_inputs)
    cbom = _document_inventory(
        result, selection.formats, files, reproducible=reproducible, compact=compact
    )
    for name, fmt in requested.items():
        if name in files:
            continue
        with _ReportBuffer(directory / name) as stream:
            _render_one(result, fmt, stream, verbose, min_severity, reproducible, compact, cbom)
            files[name] = stream.content()
    publish_bundle(directory, files, manifest=output_dir is not None)
    if output_dir is None:
        for name in files:
            print(f"Writing {directory / name}", file=sys.stderr)


def _render_projection_files(
    result: ScanResult, *, reproducible: bool, compact: bool
) -> dict[str, str]:
    """Use one CBOM payload for both inventory views and both document formats."""
    files: dict[str, str] = {}
    for fmt in (
        OutputFormat.JSON,
        OutputFormat.JSONL,
        OutputFormat.RICH4,
        OutputFormat.MARKDOWN,
        OutputFormat.CSV,
    ):
        with io.StringIO() as stream:
            # The archival bundle always keeps every finding and full Rich detail.
            _render_one(result, fmt, stream, 3, None, reproducible, compact)
            files[REPORT_NAMES[fmt]] = stream.getvalue()
    cbom_payload = build_cbom_payload(result, reproducible=reproducible)
    with io.StringIO() as stream:
        render_cbom_payload(cbom_payload, stream, compact=compact)
        files[REPORT_NAMES[OutputFormat.CBOM]] = stream.getvalue()
    with io.StringIO() as stream:
        render_cbom_markdown(cbom_payload, stream)
        files["cbom.md"] = stream.getvalue()
    certificate_pem = _certificate_text(result)
    if certificate_pem is not None:
        files["certificate.pem"] = certificate_pem
    return files


def _certificate_text(result: ScanResult) -> str | None:
    """Keep every observed certificate in its source order."""
    pems = [
        cert.pem
        for item in in_wire_order(result).evidence
        if (cert := item.certificate) and cert.pem
    ]
    return _join_pems(pems if result.target.scheme in {"tls", "cert"} else pems[:1])


def _join_pems(pems: list[str]) -> str | None:
    """Separate presented certificate blocks with exactly one newline."""
    return "\n".join(pems) + "\n" if pems else None


def default_report_path(fmt: OutputFormat) -> Path | None:
    """Return the implicit file destination shared by report commands."""
    if fmt in DOCUMENT_FORMATS:
        return Path(REPORT_NAMES[fmt])
    return None


def report_destination(
    fmt: FormatSelection, output: Path | None, directory: Path | None
) -> Path | None:
    """Bundles and report pairs check every destination before publication."""
    if directory is not None or isinstance(fmt, SelectedFiles):
        return output
    return output or default_report_path(fmt)


@contextmanager
def report_output(output_dir: Path | None, output: Path | None) -> Iterator[IO[str] | None]:
    """Commit only a completely rendered report, including a failed collection report."""
    with managed_output(output_dir, output) as stream:
        try:
            yield stream
            _commit_output(stream)
        except CbomError as exc:
            _fail(f"internal error rendering output: {exc}", EXIT_INTERNAL_ERROR)


def _render(
    result: ScanResult,
    output_format: FormatSelection,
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
    if output_dir is not None or isinstance(output_format, SelectedFiles):
        _render_bundle(
            result,
            output_dir,
            reproducible=reproducible,
            compact=compact,
            output_format=output_format,
            protected_inputs=protected_inputs,
            verbose=verbose,
            min_severity=min_severity,
        )
        return
    _render_one(result, output_format, stream, verbose, min_severity, reproducible, compact)


def _render_one(
    result: ScanResult,
    output_format: OutputFormat,
    stream: IO[str] | None,
    verbose: int,
    min_severity: Severity | None,
    reproducible: bool,
    compact: bool,
    cbom: bytes | None = None,
) -> None:
    """Use identical serializers for named files, selected sets and stdout."""
    if output_format in DOCUMENT_FORMATS:
        _render_document(result, output_format, stream, cbom=cbom)
        return
    if output_format in (OutputFormat.RICH, OutputFormat.RICH4):
        if output_format is OutputFormat.RICH:
            print("warning: --format rich is an alias for --format rich4", file=sys.stderr)
        # Preserve the direct CLI destination. Saved reports must carry their own advisories.
        render_rich4(result, stream, verbosity=verbose, min_severity=min_severity)
    else:
        target = stream if stream is not None else sys.stdout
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
