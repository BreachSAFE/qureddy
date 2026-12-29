# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""TLS endpoint → one scan → selected reports.

The TLS scanner has a dedicated public entry point alongside `cli/ssh.py`.
"""

from __future__ import annotations

from pathlib import Path
from typing import IO, TextIO

import structlog
import typer

from qureddy._branding import PROJECT_URL
from qureddy.cli._environment import parse_target_or_fail
from qureddy.cli._errors import (
    EXIT_INTERNAL_ERROR,
    EXIT_LOCAL_DEPENDENCY,
    EXIT_OK,
    EXIT_TARGET_FAILED,
    EXIT_USAGE,
    _echo_operator_diagnostic,
    _fail,
)
from qureddy.cli._execute import _execute_scan, cleanup_run_context
from qureddy.cli._help import (
    _NO_WRAP_CONTEXT_SETTINGS,
    _OUTPUT_HELP_SECTION,
    _colorize_help_text,
)
from qureddy.cli._options import (
    CompactOpt,
    DeprecatedReproducibleOpt,
    DeterministicOpt,
    FormatOpt,
    FormatSelection,
    JsonLogsOpt,
    LogOpt,
    MinSeverityOpt,
    OpenSSLOpt,
    OutputDirOpt,
    OutputOpt,
    QuietOpt,
    RetriesOpt,
    RetryDelayOpt,
    RetryOnOpt,
    SkipLegacyOpenSSLOpt,
    SniOpt,
    StartTLSOpt,
    TargetArg,
    ThemeOpt,
    TimeoutOpt,
    VerboseOpt,
    effective_quiet,
    is_human_output,
    select_output,
)
from qureddy.cli._render import _commit_output, _render, managed_output
from qureddy.cli.main import scan_app
from qureddy.collectors import NativeTLSCollector
from qureddy.core.contracts import ScanCollector, ScanSource, SourceKind
from qureddy.core.errors import CbomError, RetryConfigError
from qureddy.core.logging import start_run_logging
from qureddy.core.models import FailureCategory, ScanResult, ScanTarget, Severity
from qureddy.core.registry import CollectorRegistry
from qureddy.core.retry import parse_retry_on, validate_retry_args
from qureddy.core.targets import parse_target
from qureddy.output.document import DocumentTheme
from qureddy.scanners.tls.connection import StartTLSMode
from qureddy.scanners.tls.openssl_probe import DEFAULT_TIMEOUT_SECONDS
from qureddy.scanners.tls.scanner import (
    RetryConfig,
    TLSScanner,
)

# Tier-2 epilog for `qureddy scan tls --help` (issue #41 / ADR 0003 patterns 3-4).
#
# Help is an operator contract, not a capability oracle:
#
#   documented mode -> local OpenSSL capability -> live endpoint evidence
#          |                  |                         |
#          +------------------+-------------------------+
#                              ScanResult
#
# Keep examples executable and label endpoint claims separately from the enum.
#
# Exit-code lines reference the EXIT_* constants so a contract change there
# (e.g. issue #12's exit 70) doesn't drift the help text — single source of
# truth per agent-antipatterns "Copy-paste duplication" rule.
#
# Why every paragraph starts with `\b\n`:
#   Click's text formatter collapses single `\n` into spaces within a
#   paragraph (issue #71). The `\b` marker (literal backspace, ASCII 8)
#   tells the formatter to preserve literal newlines for THAT paragraph.
#   Each paragraph (each EXAMPLES pair, each EXIT CODES table, each
#   ENVIRONMENT table) needs its own `\b\n` prefix because blank lines
#   between paragraphs end the `\b` block. Single `\b` at the top of a
#   block isn't enough — paragraphs after the first blank reflow again.
_SCAN_TLS_EPILOG = _colorize_help_text(f"""\
EXAMPLES:

\b
# Most common: scan a known TLS test endpoint with rich console output.
qureddy scan tls tls-v1-2.badssl.com:1012

\b
# Upgrade a cleartext mail submission service before the TLS handshake.
qureddy scan tls mail.example.com:587 --starttls smtp

\b
# Machine-readable JSON for CI pipelines.
qureddy scan tls pq.cloudflareresearch.com --format json

\b
# Correlated JSON and CBOM from one network scan.
qureddy scan tls pq.cloudflareresearch.com --output-dir run/

\b
# Scan an IP target with an SNI override for a name-based virtual host.
qureddy scan tls 1.1.1.1:443 --sni one.one.one.one

\b
# Tolerate transient network hiccups (3 retries, 2s apart).
qureddy scan tls tls-v1-2.badssl.com:1012 \\
  --retry-on tls_handshake_failed \\
  --retries 3 \\
  --retry-delay 2

\b
# Compact JSON written straight to a file (stdout stays empty and clean).
qureddy scan tls tls-v1-2.badssl.com:1012 --format json --compact --output scan.json

\b
# Human report trimmed to medium-and-above findings (machine formats stay complete).
qureddy scan tls tls-v1-2.badssl.com:1012 --min-severity medium

{_OUTPUT_HELP_SECTION}

SCAN BEHAVIOR:

\b
A full scan runs separate probes for TLS 1.3 hybrid and pure post-quantum key
exchange, a TLS 1.3 classical control, legacy TLS protocols, and certificate evidence. The
`--timeout` value applies to each probe, so total wall time can be several
times the timeout. Use `-vv` to see every subprocess start and completion;
`-vvv` also adds the exact commands to Rich output.

\b
For a faster diagnostic run, lower the per-probe timeout:
qureddy scan tls tls-v1-2.badssl.com:1012 --timeout 5 -vvv

EXIT CODES:

\b
{EXIT_OK}   scan succeeded
{EXIT_TARGET_FAILED}   target scan failed (handshake, parse, etc.)
{EXIT_LOCAL_DEPENDENCY}   local dependency missing or unsupported (requires OpenSSL 3.5.x LTS)
{EXIT_USAGE}   usage / configuration error
{EXIT_INTERNAL_ERROR}  internal qureddy error (BSD sysexits.h EX_SOFTWARE)

ENVIRONMENT:

\b
NO_COLOR                Disable ANSI color (https://no-color.org).
QUREDDY_OPENSSL         Path to OpenSSL 3.5.x LTS. --openssl takes priority.
QUREDDY_LEGACY_OPENSSL  Path to OpenSSL 1.0.2u (EOL) for compatibility
                        evidence only. --skip-legacy-openssl disables it.

Project: {PROJECT_URL}
""")


def _open_run_log(
    log: Path | None, machine_format: bool, verbose: int, *, json_logs: bool, quiet: bool
) -> TextIO | None:
    """Report a log path failure as a usage error before starting the scan."""
    # Keep documents clean under 2>&1 (#194, #1076). The shared logger owns
    # the INFO floor for explicit log files, including runs with --quiet.
    try:
        return start_run_logging(
            verbosity=verbose,
            json_logs=json_logs,
            quiet=effective_quiet(quiet, machine_format, verbose),
            log=log,
        )
    except OSError as exc:
        _fail(f"cannot write --log file {log}: {exc.strerror or exc}", EXIT_USAGE)


@scan_app.command(
    "tls",
    epilog=_SCAN_TLS_EPILOG,
    # Issue #266: reuses the same _NO_WRAP_CONTEXT_SETTINGS as `app`/
    # `scan_app` instead of a separately-typed {"max_content_width": ...}
    # dict — one shared constant for "-h works + epilogs don't get
    # mangled" everywhere, so a future change can't add -h at one level
    # and silently miss another.
    context_settings=_NO_WRAP_CONTEXT_SETTINGS,
)
def scan_tls(
    target: TargetArg,
    sni: SniOpt = None,
    starttls: StartTLSOpt = None,
    openssl: OpenSSLOpt = None,
    skip_legacy_openssl: SkipLegacyOpenSSLOpt = False,
    formats: FormatOpt = None,
    theme: ThemeOpt = "white",
    output: OutputOpt = None,
    output_dir: OutputDirOpt = None,
    compact: CompactOpt = False,
    min_severity: MinSeverityOpt = None,
    timeout: TimeoutOpt = DEFAULT_TIMEOUT_SECONDS,
    retry_on: RetryOnOpt = None,
    retries: RetriesOpt = 0,
    retry_delay: RetryDelayOpt = 1.0,
    verbose: VerboseOpt = 0,
    json_logs: JsonLogsOpt = False,
    quiet: QuietOpt = False,
    log: LogOpt = None,
    deterministic: DeterministicOpt = False,
    reproducible: DeprecatedReproducibleOpt = False,
) -> None:
    """Scan a TLS endpoint for post-quantum readiness."""
    output_format, output = select_output(formats, output, output_dir, theme=theme)
    machine_format = not is_human_output(output_dir, output_format)
    log_stream = _open_run_log(log, machine_format, verbose, json_logs=json_logs, quiet=quiet)
    try:
        exit_code = _scan_and_render(
            target=target,
            sni=sni,
            starttls=starttls,
            openssl=openssl,
            skip_legacy_openssl=skip_legacy_openssl,
            output_format=output_format,
            theme=theme,
            machine_format=machine_format,
            output=output,
            output_dir=output_dir,
            compact=compact,
            min_severity=min_severity,
            timeout=timeout,
            retry_on=retry_on,
            retries=retries,
            retry_delay=retry_delay,
            verbose=verbose,
            reproducible=deterministic or reproducible,
        )
        raise typer.Exit(code=exit_code)
    finally:
        cleanup_run_context(log_stream)


def _scan_and_render(
    *,
    target: str,
    sni: str | None,
    starttls: StartTLSMode | None,
    openssl: str | None,
    skip_legacy_openssl: bool,
    output_format: FormatSelection,
    theme: DocumentTheme,
    machine_format: bool,
    output: Path | None,
    output_dir: Path | None,
    compact: bool,
    min_severity: Severity | None,
    timeout: int,
    retry_on: str | None,
    retries: int,
    retry_delay: float,
    verbose: int,
    reproducible: bool,
) -> int:
    with managed_output(output_dir, output) as output_stream:
        retry_set = _parse_retry_args(retry_on, retries, retry_delay)
        scan_target = _parse_cli_target(target, sni, starttls)
        structlog.contextvars.bind_contextvars(target=scan_target.locator)
        scanner = _build_tls_scanner(
            openssl, retries, retry_delay, retry_set, starttls, skip_legacy_openssl
        )
        result, exit_code = _execute_scan(
            _select_tls_scanner(scanner, scan_target),
            scan_target,
            timeout,
            machine_format=machine_format,
        )
        if not _render_result(
            result,
            output_format,
            verbose,
            theme=theme,
            reproducible=reproducible,
            compact=compact,
            min_severity=min_severity,
            stream=output_stream,
            output_dir=output_dir,
            machine_format=machine_format,
        ):
            return EXIT_INTERNAL_ERROR
        # Issue #1513: commit output only after successful render.
        _commit_output(output_stream)
        return exit_code


def _render_result(
    result: ScanResult,
    output_format: FormatSelection,
    verbose: int,
    *,
    theme: DocumentTheme,
    reproducible: bool,
    compact: bool,
    min_severity: Severity | None,
    stream: IO[str] | None,
    output_dir: Path | None,
    machine_format: bool,
) -> bool:
    """Render one result and convert renderer failures to an operator diagnostic."""
    try:
        _render(
            result,
            output_format,
            verbose,
            theme=theme,
            reproducible=reproducible,
            compact=compact,
            min_severity=min_severity,
            stream=stream,
            output_dir=output_dir,
        )
    except CbomError as exc:
        _echo_operator_diagnostic(
            f"internal error rendering output: {exc}", machine_format=machine_format
        )
        return False
    return True


def _build_tls_scanner(
    openssl: str | None,
    retries: int,
    retry_delay: float,
    retry_set: frozenset[FailureCategory],
    starttls: StartTLSMode | None = None,
    skip_legacy_openssl: bool = False,
) -> TLSScanner:
    """Build the configured native scanner before registry selection."""
    return TLSScanner(
        openssl_path=openssl,
        retry=RetryConfig(retries=retries, retry_delay=retry_delay, retry_on=retry_set),
        starttls=starttls,
        skip_legacy_openssl=skip_legacy_openssl,
    )


def _select_tls_scanner(scanner: TLSScanner, target: ScanTarget) -> ScanCollector:
    """Select the native TLS collector through the protocol registry."""
    return CollectorRegistry([NativeTLSCollector(scanner)]).select_scanner(
        ScanSource(kind=SourceKind.ENDPOINT, protocol="tls", locator=target.locator)
    )


def _parse_retry_args(
    retry_on: str | None,
    retries: int,
    retry_delay: float,
) -> frozenset[FailureCategory]:
    """Parse + validate retry CLI args; exit 4 on bad input."""
    try:
        retry_set = parse_retry_on(retry_on)
        validate_retry_args(retries=retries, retry_delay=retry_delay, retry_on=retry_set)
    except RetryConfigError as exc:
        _fail(str(exc), EXIT_USAGE)
    return retry_set


def _parse_cli_target(target: str, sni: str | None, starttls: StartTLSMode | None) -> ScanTarget:
    """Parse the positional target arg; exit 4 on a malformed target."""
    parsed = parse_target_or_fail(parse_target, target, sni_override=sni)
    return parsed.model_copy(update={"starttls_mode": starttls})
