# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""The `qureddy scan ssh` command body (issue #278)."""

from __future__ import annotations

import re
from datetime import UTC, datetime

import typer

from qureddy._branding import PROJECT_URL
from qureddy.cli._environment import block_internal_targets
from qureddy.cli._errors import (
    EXIT_INTERNAL_ERROR,
    EXIT_OK,
    EXIT_TARGET_FAILED,
    EXIT_USAGE,
    _echo_operator_diagnostic,
    _fail,
)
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
    JsonLogsOpt,
    MinSeverityOpt,
    OutputDirOpt,
    OutputOpt,
    QuietOpt,
    SshTargetArg,
    TimeoutOpt,
    VerboseOpt,
    is_human_output,
)
from qureddy.cli._render import _commit_output, _open_output_file, _prepare_output_dir, _render
from qureddy.cli.main import scan_app
from qureddy.collectors import NativeSSHCollector
from qureddy.core.contracts import ScanCollector, ScanSource, SourceKind
from qureddy.core.errors import CbomError, SSHProbeError, TargetParseError
from qureddy.core.logging import start_run_logging
from qureddy.core.models import OutputFormat, ScanResult, ScanTarget
from qureddy.core.registry import CollectorRegistry
from qureddy.core.targets import parse_ssh_target
from qureddy.scanners.ssh.scanner import (  # noqa: F401 - compatibility patch target for embedders
    SSHScanner,
    build_ssh_failure_result,
    scan_ssh,
)

_SCAN_SSH_EPILOG = _colorize_help_text(f"""\
EXAMPLES:

\b
# Check an SSH/SFTP endpoint for post-quantum readiness.
qureddy scan ssh github.com

\b
# An explicit SSH port.
qureddy scan ssh github.com:22

\b
# Machine-readable JSON.
qureddy scan ssh github.com --format json

\b
# Compact JSON written straight to a file (stdout stays empty and clean).
qureddy scan ssh github.com --format json --compact --output scan.json

\b
# Human report trimmed to medium-and-above findings (machine formats stay complete).
qureddy scan ssh github.com --min-severity medium

{_OUTPUT_HELP_SECTION}

VERDICTS:

\b
transitional_hybrid   PQ hybrid KEX negotiated or confirmed (requires a client probe)
quantum_vulnerable    classical KEX only -- harvest-now-decrypt-later exposure
classically_weak      a weak/deprecated host key (e.g. ssh-dss) is offered
unknown               PQ hybrid offered but not confirmed (KEXINIT-only observation)

NOTE: SSH scans read the server's KEXINIT name-list (what it offers) without
completing a handshake. When a PQ hybrid like mlkem768x25519 appears in
offers alongside classical algorithms, readiness remains "unknown" because
the scan cannot confirm whether a PQ session would actually negotiate.

WHAT IT CHECKS (two axes):

\b
Key exchange   does the server offer a post-quantum hybrid KEX group?
Host key       are the host-key signature algorithms classical or weak?

\b
No OpenSSL needed -- SSH posture is read from the cleartext KEXINIT, so the
LibreSSL/OpenSSL prerequisite that applies to `scan tls` does NOT apply here.
SFTP endpoints are usually IP-allowlisted: run this from inside your perimeter.

EXIT CODES:

\b
0   scan succeeded
2   target scan failed (unreachable, port closed, malformed response)
4   usage / configuration error

Project: {PROJECT_URL}
""")


def _clean_ssh_error(msg: str) -> str:
    """Reduce a raw SSH probe error to a clean, operator-facing message.

    Strips Python's `[Errno N]` prefix and rewrites the common OS-level
    failure shapes (DNS, refused, timeout) into actionable language, so the
    CLI never surfaces a raw `[Errno 8] nodename nor servname provided`.
    """
    cleaned = re.sub(r"\[Errno \d+\]\s*", "", msg)
    lowered = cleaned.lower()
    head = cleaned.split(" failed:")[0]
    if "nodename nor servname" in lowered or "name or service not known" in lowered:
        return f"{head} failed: host could not be resolved (DNS lookup failed)"
    if "connection refused" in lowered:
        return f"{head} failed: connection refused"
    if "timed out" in lowered:
        return f"{cleaned} — is that host:port actually an SSH endpoint?"
    return cleaned


@scan_app.command("ssh", epilog=_SCAN_SSH_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_ssh_cmd(
    target: SshTargetArg,
    fmt: FormatOpt = OutputFormat.RICH,
    output: OutputOpt = None,
    output_dir: OutputDirOpt = None,
    compact: CompactOpt = False,
    min_severity: MinSeverityOpt = None,
    timeout: TimeoutOpt = 8,
    verbose: VerboseOpt = 0,
    json_logs: JsonLogsOpt = False,
    quiet: QuietOpt = False,
    deterministic: DeterministicOpt = False,
    reproducible: DeprecatedReproducibleOpt = False,
) -> None:
    """Scan an SSH endpoint for post-quantum readiness."""
    machine_format = not is_human_output(output_dir, fmt)
    effective_quiet = quiet or (machine_format and verbose == 0)
    start_run_logging(verbosity=verbose, json_logs=json_logs, quiet=effective_quiet, log=None)
    scan_target = _parse_ssh_scan_target(target)
    _prepare_output_dir(output_dir, output)
    output_stream = _open_output_file(output)
    try:
        result, exit_code = _run_ssh_probe(
            _select_ssh_scanner(scan_target),
            scan_target,
            timeout,
            machine_format=machine_format,
        )
        try:
            _render(
                result,
                fmt,
                verbose,
                reproducible=deterministic or reproducible,
                compact=compact,
                min_severity=min_severity,
                stream=output_stream,
                output_dir=output_dir,
            )
        except CbomError as exc:
            # #344: map a render-boundary defect to the exit-code contract, not a traceback.
            _echo_operator_diagnostic(
                f"internal error rendering output: {exc}", machine_format=machine_format
            )
            raise typer.Exit(code=EXIT_INTERNAL_ERROR) from None
        # Issue #1513: commit output only after successful render.
        _commit_output(output_stream)
        if exit_code != EXIT_OK:
            raise typer.Exit(code=exit_code)
    finally:
        if output_stream is not None:
            output_stream.close()


def _run_ssh_probe(
    scanner: ScanCollector,
    scan_target: ScanTarget,
    timeout: int,
    *,
    machine_format: bool,
) -> tuple[ScanResult, int]:
    """Run the SSH probe; map a failure to a document + exit or a rich early-exit.

    On success returns ``(result, 0)``. On an ``SSHProbeError`` the cleaned
    message is echoed to stderr; rich mode then exits 2 with no document, while
    machine formats return a failure document carrying ``summary.failure_category``
    plus exit 2 (issue #30) so stdout is never left empty.
    """
    started = datetime.now(UTC)
    try:
        return scanner.scan(scan_target, timeout_seconds=timeout), EXIT_OK
    except SSHProbeError as exc:
        # Capture completion time immediately, before diagnostic output.
        completed = datetime.now(UTC)
        # Present a clean, classified message on stderr — never the raw
        # OSError/errno. Exit 2 (target scan failed), same contract as tls.
        cleaned = _clean_ssh_error(str(exc))
        _echo_operator_diagnostic(f"ssh scan failed: {cleaned}", machine_format=machine_format)
        if not machine_format:
            raise typer.Exit(code=EXIT_TARGET_FAILED) from None
        result = build_ssh_failure_result(
            scan_target, exc, cleaned_error=cleaned, started_at=started, completed_at=completed
        )
        return result, EXIT_TARGET_FAILED


def _parse_ssh_scan_target(target: str) -> ScanTarget:
    """Parse an SSH CLI target and preserve the usage-error contract."""
    try:
        return parse_ssh_target(target, block_internal=block_internal_targets())
    except TargetParseError as exc:
        _fail(f"invalid target: {exc}", EXIT_USAGE)


def _select_ssh_scanner(target: ScanTarget) -> ScanCollector:
    """Select the native SSH collector through the protocol registry."""
    return CollectorRegistry([NativeSSHCollector(SSHScanner())]).select_scanner(
        ScanSource(kind=SourceKind.ENDPOINT, protocol="ssh", locator=target.locator)
    )
