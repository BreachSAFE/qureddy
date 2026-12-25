# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Output-format dispatch and output-file handling for the scan commands."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import IO

from qureddy.cli._errors import EXIT_INTERNAL_ERROR, EXIT_USAGE, _fail
from qureddy.core.models import OutputFormat, ScanResult, Severity
from qureddy.output.cbom import build_cbom_payload, render_cbom, render_cbom_payload
from qureddy.output.json import render_json
from qureddy.output.jsonl import render_jsonl
from qureddy.output.markdown import render_cbom_markdown, render_markdown
from qureddy.output.nuclei_jsonl import render_nuclei_jsonl
from qureddy.output.ocsf import render_ocsf
from qureddy.output.rich4 import render_rich4
from qureddy.output.sarif import render_sarif


def _open_output_file(output: Path | None) -> IO[str] | None:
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
    # Return a StringIO buffer; _commit_output will atomically write to the path.
    buf = io.StringIO()
    buf.name = str(output)  # type: ignore[attr-defined]  # Attach path for _commit_output
    return buf


def _commit_output(stream: IO[str] | None) -> None:
    """Atomically write the buffered output to the destination file.

    Issue #1513: preserve previous reports when scan or render fails. Write to
    a temporary file beside the destination, then rename on success.
    """
    if stream is None or not hasattr(stream, "name") or stream.name == "<stdout>":
        return
    output = Path(stream.name)
    content = stream.getvalue()
    temp_fd = None
    temp_path: Path | None = None
    try:
        temp_fd, temp_name = tempfile.mkstemp(
            prefix=".qureddy-", suffix=".tmp", dir=output.parent, text=True
        )
        temp_path = Path(temp_name)
        with open(temp_fd, "w", encoding="utf-8", closefd=True) as f:
            temp_fd = None  # Ownership transferred to context manager
            f.write(content)
        temp_path.replace(output)
        temp_path = None  # Successfully replaced
    except OSError as exc:
        _fail(
            f"cannot write --output file {output}: {exc.strerror or exc}",
            EXIT_INTERNAL_ERROR,
        )
    finally:
        if temp_fd is not None:
            import os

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


def prepare_output(
    output_dir: Path | None, output: Path | None
) -> IO[str] | None:
    """Prepare output destination and return the stream (caller owns it).

    Validates --output-dir, creates directories as needed, and opens the
    --output file buffer. The two options are mutually exclusive.
    """
    _prepare_output_dir(output_dir, output)
    return _open_output_file(output)


def _render_bundle(
    result: ScanResult,
    output_dir: Path,
    *,
    reproducible: bool,
    compact: bool,
) -> None:
    """Publish every projection as one complete, rollback-safe bundle.

    The destination is prepared before scanning, so it already exists when
    this function is called.  Rendered files are written to a private staging
    directory first.  Commit replaces the public files only after every write
    succeeds; a failure restores the previous bundle and never leaves a new
    partial bundle visible.  ``manifest.json`` is the completion marker and
    records hashes for the published artifacts.
    """
    files = _render_projection_files(result, reproducible=reproducible, compact=compact)
    stage: Path | None = None
    backup: Path | None = None
    preserve_backup = False
    installed: list[Path] = []
    try:
        stage = _stage_bundle(output_dir, files)
        backup = Path(tempfile.mkdtemp(prefix=".qureddy-backup-", dir=output_dir))
        _install_staged_bundle(output_dir, stage, files, backup, installed)
    except OSError as exc:
        preserve_backup, rollback_error = _rollback_bundle(output_dir, backup, installed)
        if rollback_error is not None:
            _fail(rollback_error, EXIT_INTERNAL_ERROR)
        if not preserve_backup:
            backup = None
        _fail(
            f"cannot publish scan bundle in {output_dir}: {exc.strerror or exc}",
            EXIT_INTERNAL_ERROR,
        )
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)
        if backup is not None and not preserve_backup:
            shutil.rmtree(backup, ignore_errors=True)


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


def _stage_bundle(output_dir: Path, files: dict[str, str]) -> Path:
    """Write all projections and their manifest into a private stage."""
    stage = Path(tempfile.mkdtemp(prefix=".qureddy-bundle-", dir=output_dir))
    try:
        for name, content in files.items():
            (stage / name).write_text(content, encoding="utf-8")
        manifest = _bundle_manifest(stage, files)
        (stage / "manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
        )
    except OSError:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return stage


def _install_staged_bundle(
    output_dir: Path,
    stage: Path,
    files: dict[str, str],
    backup: Path,
    installed: list[Path],
) -> None:
    """Replace managed files while exposing partial progress to rollback."""
    # ``certificate.pem`` is managed even when this scan has no certificate;
    # moving it into the rollback directory removes stale evidence safely.
    managed_names = dict.fromkeys((*files, "manifest.json", "certificate.pem"))
    for name in managed_names:
        destination = output_dir / name
        if destination.exists():
            destination.replace(backup / name)
        if name in files or name == "manifest.json":
            (stage / name).replace(destination)
            installed.append(destination)


def _rollback_bundle(
    output_dir: Path, backup: Path | None, installed: list[Path]
) -> tuple[bool, str | None]:
    """Restore a prior bundle and report whether a failed restore needs preserving."""
    try:
        for destination in installed:
            destination.unlink(missing_ok=True)
        if backup is not None:
            for saved in backup.iterdir():
                saved.replace(output_dir / saved.name)
    except OSError as rollback_exc:
        backup_location = backup if backup is not None else output_dir
        return (
            True,
            f"cannot publish scan bundle in {output_dir}; rollback failed "
            f"({rollback_exc}) - originals kept in {backup_location}",
        )
    if backup is not None:
        shutil.rmtree(backup, ignore_errors=True)
    return False, None


def _certificate_text(result: ScanResult) -> str | None:
    """Keep every observed certificate in its source order."""
    pems = [item.certificate_pem for item in result.evidence if item.certificate_pem]
    return _join_pems(pems if result.target.scheme in {"tls", "cert"} else pems[:1])


def _join_pems(pems: list[str]) -> str | None:
    """Separate presented certificate blocks with exactly one newline."""
    return "\n".join(pems) + "\n" if pems else None


def _bundle_manifest(stage: Path, files: dict[str, str]) -> dict[str, object]:
    """Build the completion manifest from bytes already written to staging."""
    artifacts = []
    for name in files:
        data = (stage / name).read_bytes()
        artifacts.append(
            {
                "name": name,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return {
        "schema_version": "qureddy.output_bundle.v1",
        "status": "complete",
        "artifacts": artifacts,
    }


def _render(  # noqa: PLR0912 -- format dispatch requires branches
    result: ScanResult,
    output_format: OutputFormat,
    verbose: int,
    *,
    reproducible: bool = False,
    compact: bool = False,
    min_severity: Severity | None = None,
    stream: IO[str] | None = None,
    output_dir: Path | None = None,
) -> None:
    """Dispatch to the JSON, CBOM, JSONL, Markdown, PDF, HTML, or Rich renderer.

    ``stream`` defaults to the current ``sys.stdout``; ``--output`` supplies a
    file stream instead, which keeps stdout empty (and byte-clean) for the
    machine formats. ``compact`` minifies the JSON/CBOM document; ``min_severity``
    trims the human findings table only — the machine document stays complete
    (issue #30 machine-purity contract).
    """
    if output_dir is not None:
        _render_bundle(result, output_dir, reproducible=reproducible, compact=compact)
        return
    # PDF and HTML are binary formats - auto-generate filename if no --output
    # Issue #1520: write to temp file first, then atomic rename on success
    auto_opened: IO[bytes] | IO[str] | None = None
    auto_temp_path: Path | None = None
    auto_final_path: Path | None = None
    if output_format in (OutputFormat.PDF, OutputFormat.HTML) and stream is None:
        ext = output_format.value
        auto_final_path = Path(f"report.{ext}")
        mode = "wb" if output_format is OutputFormat.PDF else "w"
        # Create temp file in same directory for atomic rename
        import tempfile as _tf

        fd, temp_name = _tf.mkstemp(prefix=".qureddy-", suffix=f".{ext}", dir=auto_final_path.parent)
        auto_temp_path = Path(temp_name)
        auto_opened = open(fd, mode, closefd=True)  # noqa: SIM115 -- fd ownership
        stream = auto_opened
        print(f"Writing {auto_final_path}", file=sys.stderr)
    try:
        target = stream if stream is not None else sys.stdout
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
        elif output_format is OutputFormat.RICH:
            print("warning: --format rich is an alias for --format rich4", file=sys.stderr)
            render_rich4(result, target, verbosity=verbose, min_severity=min_severity)
        elif output_format is OutputFormat.RICH4:
            render_rich4(result, target, verbosity=verbose, min_severity=min_severity)
        elif output_format is OutputFormat.PDF:
            from qureddy.output.pdf import render_pdf  # noqa: PLC0415 -- lazy import for optional dependency

            render_pdf(result, target)
        elif output_format is OutputFormat.HTML:
            from qureddy.output.html import render_html  # noqa: PLC0415 -- lazy import for optional dependency

            render_html(result, target)
        elif output_format is OutputFormat.CSV:
            from qureddy.output.csv_prisma import render_prisma_csv  # noqa: PLC0415

            render_prisma_csv(result, target)
        elif output_format is OutputFormat.SARIF:
            render_sarif(result, target)
        elif output_format is OutputFormat.OCSF:
            render_ocsf(result, target)
        # Atomic rename on success (#1520)
        if auto_temp_path is not None and auto_final_path is not None:
            auto_opened.close()
            auto_opened = None
            auto_temp_path.replace(auto_final_path)
            auto_temp_path = None
    finally:
        if auto_opened is not None:
            auto_opened.close()
        # Clean up temp file on failure
        if auto_temp_path is not None:
            auto_temp_path.unlink(missing_ok=True)
