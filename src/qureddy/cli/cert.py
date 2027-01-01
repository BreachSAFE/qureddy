# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Certificate path → one scan → selected reports."""

from __future__ import annotations

import os
from pathlib import Path
from typing import IO, TYPE_CHECKING, Annotated, TextIO

import typer

from qureddy._branding import PROJECT_URL
from qureddy.cli._errors import (
    EXIT_INTERNAL_ERROR,
    EXIT_LOCAL_DEPENDENCY,
    EXIT_TARGET_FAILED,
    EXIT_USAGE,
    _fail,
)
from qureddy.cli._execute import cleanup_run_context
from qureddy.cli._help import (
    _NO_WRAP_CONTEXT_SETTINGS,
    _OUTPUT_HELP_SECTION,
    _SAMPLE_GUIDE,
    _SAMPLE_OPENSSL,
    _SAMPLE_ROOT,
    _colorize_help_text,
)
from qureddy.cli._options import (
    CompactOpt,
    DeprecatedReproducibleOpt,
    DeterministicOpt,
    FormatOpt,
    FormatSelection,
    JsonLogsOpt,
    MinSeverityOpt,
    OpenSSLOpt,
    OutputDirOpt,
    OutputOpt,
    QuietOpt,
    SelectedFiles,
    ThemeOpt,
    TimeoutOpt,
    VerboseOpt,
    effective_quiet,
    is_human_output,
    select_output,
)
from qureddy.cli._render import (
    _commit_output,
    _render,
    default_report_path,
    prepare_output,
    protect_inputs,
)
from qureddy.cli.main import scan_app
from qureddy.core.errors import CbomError, CertificateParseError, _LocalOpenSSLProblem
from qureddy.core.logging import start_run_logging
from qureddy.scanners.cert.scanner import certificate_files, scan_certificates

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult, Severity
    from qureddy.output.document import DocumentTheme

_CERT_EPILOG = _colorize_help_text(f"""\
EXAMPLES:

\b
# Inspect one PEM, CRT, CER, or DER certificate without network access.
qureddy scan cert /etc/ssl/certs/server.crt

\b
# {_SAMPLE_GUIDE}
qureddy scan cert {_SAMPLE_ROOT}/certs/self_signed.pem{_SAMPLE_OPENSSL} --format json
qureddy scan cert {_SAMPLE_ROOT}/certs/ml_dsa_87.pem{_SAMPLE_OPENSSL} --format cbom

\b
# One PEM file can contain several certificates. Keep a complete run.
qureddy scan cert {_SAMPLE_ROOT}/certs/two_cert_chain.pem{_SAMPLE_OPENSSL} --output-dir ./cert-run

\b
# Read the entire certificate directory and emit a CycloneDX 1.7 CBOM.
qureddy scan cert {_SAMPLE_ROOT}/certs{_SAMPLE_OPENSSL} --format cbom

{_OUTPUT_HELP_SECTION}

One certificate earns a scoped QuScore from its subject key, issuer signature,
permitted uses and validity at scan time. Inspect the purpose and any grade limit.
Multiple certificates retain their observations without a combined grade.
This offline scan does not validate trust paths. Use scan tls for an endpoint grade.

Project: {PROJECT_URL}
""")

CertPathArg = Annotated[Path, typer.Argument(help="PEM/DER certificate file or directory.")]


@scan_app.command("cert", epilog=_CERT_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_cert_cmd(
    path: CertPathArg,
    openssl: OpenSSLOpt = None,
    formats: FormatOpt = None,
    theme: ThemeOpt = "white",
    output: OutputOpt = None,
    output_dir: OutputDirOpt = None,
    compact: CompactOpt = False,
    min_severity: MinSeverityOpt = None,
    timeout: TimeoutOpt = 30,
    verbose: VerboseOpt = 0,
    json_logs: JsonLogsOpt = False,
    quiet: QuietOpt = False,
    deterministic: DeterministicOpt = False,
    reproducible: DeprecatedReproducibleOpt = False,
) -> None:
    """Scan PEM/DER certificate files or a directory without network access."""
    _validate_path(path)
    fmt, output = select_output(formats, output, output_dir, theme=theme)
    inputs = _certificate_inputs(path, fmt, output, output_dir)
    log_stream = _start_cert_logging(verbose, json_logs, quiet, output_dir, fmt)
    output_stream = prepare_output(output_dir, output)
    try:
        result = _run_cert_scan(path, openssl, timeout)
        _render_cert_result(
            result,
            fmt,
            verbose,
            output_stream,
            output_dir,
            compact,
            min_severity,
            deterministic or reproducible,
            inputs,
            theme=theme,
        )
        # Issue #1513: commit output only after successful render.
        _commit_output(output_stream)
    finally:
        if output_stream is not None:
            output_stream.close()
        cleanup_run_context(log_stream)


def _validate_path(path: Path) -> None:
    """Apply the CLI usage contract before opening the scan logger."""
    if not path.exists():
        _fail(f"certificate path does not exist: {path}", EXIT_USAGE)
    if not path.is_file() and not path.is_dir():
        _fail(f"certificate path is not a file or directory: {path}", EXIT_USAGE)


def _protect_sources(
    path: Path, output: Path | None, directory: Path | None
) -> tuple[os.stat_result, ...]:
    """Keep the checked identities for bundle validation before publication."""
    if directory is not None and (not directory.exists() or not any(directory.iterdir())):
        return ()
    identities = tuple(source.stat() for source in certificate_files(path))
    if output is not None:
        protect_inputs(output, identities)
    return identities


def _certificate_inputs(
    path: Path, fmt: FormatSelection, output: Path | None, output_dir: Path | None
) -> tuple[os.stat_result, ...]:
    """Protect certificate files and hard links whenever an output could replace them."""
    try:
        directory = fmt.directory if isinstance(fmt, SelectedFiles) else None
        directory = directory or output_dir
        if directory is None and not isinstance(fmt, SelectedFiles):
            output = output or default_report_path(fmt)
            if output is None or not output.exists():
                return ()
        return _protect_sources(path, output, directory)
    except OSError, CertificateParseError:
        _fail("cannot read certificate input or check output path", EXIT_USAGE)


def _start_cert_logging(
    verbose: int, json_logs: bool, quiet: bool, output_dir: Path | None, fmt: FormatSelection
) -> TextIO | None:
    machine_format = not is_human_output(output_dir, fmt)
    return start_run_logging(
        verbosity=verbose,
        json_logs=json_logs,
        quiet=effective_quiet(quiet, machine_format, verbose),
        log=None,
    )


def _run_cert_scan(path: Path, openssl: str | None, timeout: int) -> ScanResult:
    try:
        return scan_certificates(path, openssl_path=openssl, timeout_seconds=timeout)
    except _LocalOpenSSLProblem as exc:
        _fail(str(exc), EXIT_LOCAL_DEPENDENCY)
    except CertificateParseError as exc:
        _fail(f"certificate scan failed: {exc}", EXIT_TARGET_FAILED)


def _render_cert_result(
    result: ScanResult,
    fmt: FormatSelection,
    verbose: int,
    output_stream: IO[str] | None,
    output_dir: Path | None,
    compact: bool,
    min_severity: Severity | None,
    reproducible: bool,
    inputs: tuple[os.stat_result, ...],
    *,
    theme: DocumentTheme,
) -> None:
    try:
        _render(
            result,
            fmt,
            verbose,
            theme=theme,
            reproducible=reproducible,
            compact=compact,
            min_severity=min_severity,
            stream=output_stream,
            output_dir=output_dir,
            protected_inputs=inputs,
        )
    except CbomError as exc:
        _fail(f"internal error rendering output: {exc}", EXIT_INTERNAL_ERROR)
