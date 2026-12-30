# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""IKE endpoint → one scan → selected reports."""

from __future__ import annotations

import typer

from qureddy._branding import PROJECT_URL
from qureddy.cli._environment import parse_target_or_fail
from qureddy.cli._errors import EXIT_LOCAL_DEPENDENCY, EXIT_OK, EXIT_USAGE, _fail
from qureddy.cli._execute import _execute_scan
from qureddy.cli._help import _NO_WRAP_CONTEXT_SETTINGS, _OUTPUT_HELP_SECTION, _colorize_help_text
from qureddy.cli._options import (
    CompactOpt,
    DeprecatedReproducibleOpt,
    DeterministicOpt,
    FormatOpt,
    IkeScanOpt,
    IkeTargetArg,
    JsonLogsOpt,
    MinSeverityOpt,
    NatTOpt,
    OutputDirOpt,
    OutputOpt,
    QuietOpt,
    SourcePortOpt,
    ThemeOpt,
    TimeoutOpt,
    VerboseOpt,
    VerifyMainOpt,
    configure_output_logging,
    select_output,
)
from qureddy.cli._render import _commit_output, _render, managed_output
from qureddy.cli.main import scan_app
from qureddy.core.contracts import ScanSource, SourceKind
from qureddy.core.models import ScanTarget
from qureddy.core.registry import CollectorRegistry
from qureddy.core.targets import parse_ike_target
from qureddy.scanners.ike import IkeScanAdapter, IKEScanner
from qureddy.scanners.ike.main_capture import check_local_main

_SCAN_IKE_EPILOG = _colorize_help_text(f"""\
EXAMPLES:

\b
qureddy scan ike free-nl.hide.me
qureddy scan ike free-nl.hide.me --nat-t
qureddy scan ike 192.0.2.10 --source-port 500 --format json

TRUST BOUNDARY:

\b
Stock ike-scan supplies lower-trust discovery evidence. Its IKEv2 sender is
experimental and sends one default proposal. QuReddy reports transform identifiers,
Historic IKEv1, weak algorithms, explicit NOTIFY responses, and Aggressive Mode exposure.
It does not claim final negotiation, RFC 9370 additional-key-exchange completion,
favorable post-quantum readiness, or HNDL protection from this backend.

{_OUTPUT_HELP_SECTION}

EXIT CODES:

\b
0   scan completed, including silence or explicit rejection with unknown posture
2   target probe timed out or returned malformed output
3   ike-scan is missing or unusable
4   usage / configuration error

Project: {PROJECT_URL}
""")


def _parse_ike_scan_target(target: str) -> ScanTarget:
    """Parse one CLI target and convert validation errors to usage exits."""
    return parse_target_or_fail(parse_ike_target, target)


def _select_ike_scanner(
    target: ScanTarget,
    *,
    binary_name: str,
    source_port: int,
    nat_t: bool,
    verify_main: bool = False,
) -> IKEScanner:
    """Select the configured IKE scanner through the canonical registry."""
    if verify_main:
        try:
            check_local_main(target.host, target.port, source_port, nat_t=nat_t)
        except ValueError as exc:
            _fail(str(exc), EXIT_USAGE)
        except OSError as exc:
            _fail(str(exc), EXIT_LOCAL_DEPENDENCY)
    scanner = IKEScanner(
        IkeScanAdapter(binary_name, source_port=source_port, verify_main=verify_main),
        nat_t=nat_t,
    )
    selected = CollectorRegistry([scanner]).select_scanner(
        ScanSource(kind=SourceKind.ENDPOINT, protocol="ike", locator=target.locator)
    )
    if not isinstance(selected, IKEScanner):  # pragma: no cover - registry invariant
        raise TypeError("IKE registry returned an incompatible scanner")
    return selected


@scan_app.command("ike", epilog=_SCAN_IKE_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_ike_cmd(
    target: IkeTargetArg,
    formats: FormatOpt = None,
    theme: ThemeOpt = "white",
    output: OutputOpt = None,
    output_dir: OutputDirOpt = None,
    compact: CompactOpt = False,
    min_severity: MinSeverityOpt = None,
    timeout: TimeoutOpt = 8,
    ike_scan: IkeScanOpt = "ike-scan",
    nat_t: NatTOpt = False,
    source_port: SourcePortOpt = 0,
    verify_main: VerifyMainOpt = False,
    verbose: VerboseOpt = 0,
    json_logs: JsonLogsOpt = False,
    quiet: QuietOpt = False,
    deterministic: DeterministicOpt = False,
    reproducible: DeprecatedReproducibleOpt = False,
) -> None:
    """Scan an IKE endpoint with the optional stock ike-scan executable."""
    fmt, output = select_output(formats, output, output_dir, theme=theme)
    machine_format = configure_output_logging(output_dir, fmt, verbose, quiet, json_logs)
    scan_target = _parse_ike_scan_target(target)
    with managed_output(output_dir, output) as output_stream:
        scanner = _select_ike_scanner(
            scan_target,
            binary_name=ike_scan,
            source_port=source_port,
            nat_t=nat_t,
            verify_main=verify_main,
        )
        result, exit_code = _execute_scan(
            scanner, scan_target, timeout, machine_format=machine_format
        )
        _render(
            result,
            fmt,
            verbose,
            theme=theme,
            reproducible=deterministic or reproducible,
            compact=compact,
            min_severity=min_severity,
            stream=output_stream,
            output_dir=output_dir,
        )
        # Issue #1513: commit output only after successful render.
        _commit_output(output_stream)
        if exit_code != EXIT_OK:
            raise typer.Exit(code=exit_code)
