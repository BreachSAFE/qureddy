# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""The ``qureddy scan cert`` offline certificate command."""

from __future__ import annotations

from pathlib import Path
from typing import IO, Annotated, TextIO

import typer

from qureddy._branding import PROJECT_URL
from qureddy.cli._errors import EXIT_INTERNAL_ERROR, EXIT_TARGET_FAILED, EXIT_USAGE, _fail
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
    JsonLogsOpt,
    MinSeverityOpt,
    OpenSSLOpt,
    OutputDirOpt,
    OutputOpt,
    QuietOpt,
    TimeoutOpt,
    VerboseOpt,
    effective_quiet,
    is_human_output,
)
from qureddy.cli._render import _commit_output, _render, prepare_output
from qureddy.cli.main import scan_app
from qureddy.core.errors import CbomError, CertificateParseError, LocalOpenSSLMissing
from qureddy.core.logging import start_run_logging
from qureddy.core.models import OutputFormat, ScanResult, Severity
from qureddy.scanners.cert import scan_certificates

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

The scanner reads certificate bytes from the supplied path only. It does not
connect to hosts, validate trust, or claim a network chain was observed.

Project: {PROJECT_URL}
""")

CertPathArg = Annotated[Path, typer.Argument(help="PEM/DER certificate file or directory.")]


@scan_app.command("cert", epilog=_CERT_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_cert_cmd(
    path: CertPathArg,
    openssl: OpenSSLOpt = None,
    fmt: FormatOpt = OutputFormat.RICH,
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


def _start_cert_logging(
    verbose: int, json_logs: bool, quiet: bool, output_dir: Path | None, fmt: OutputFormat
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
    except LocalOpenSSLMissing as exc:
        _fail(str(exc), 3)
    except CertificateParseError as exc:
        _fail(f"certificate scan failed: {exc}", EXIT_TARGET_FAILED)


def _render_cert_result(
    result: ScanResult,
    fmt: OutputFormat,
    verbose: int,
    output_stream: IO[str] | None,
    output_dir: Path | None,
    compact: bool,
    min_severity: Severity | None,
    reproducible: bool,
) -> None:
    try:
        _render(
            result,
            fmt,
            verbose,
            reproducible=reproducible,
            compact=compact,
            min_severity=min_severity,
            stream=output_stream,
            output_dir=output_dir,
        )
    except CbomError as exc:
        _fail(f"internal error rendering output: {exc}", EXIT_INTERNAL_ERROR)
