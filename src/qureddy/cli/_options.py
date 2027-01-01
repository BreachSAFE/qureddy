# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Shared option declarations → Typer scan commands → CLI help and typed values.

Module-level Annotated aliases compress the Typer option surface so
each command body stays under the 50-line ceiling. Each `OptT` is the
single canonical declaration of one CLI option.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import typer

from qureddy._branding import VERSION_BANNER
from qureddy.cli._errors import EXIT_OK, EXIT_USAGE, _fail
from qureddy.core.logging import start_run_logging
from qureddy.core.models import OutputFormat, Severity
from qureddy.core.retry import MAX_RETRIES, MAX_RETRY_DELAY_SECONDS, RETRYABLE_CATEGORY_VALUES
from qureddy.output.document import DocumentTheme
from qureddy.scanners.tls.connection import StartTLSMode
from qureddy.scanners.tls.openssl_probe import MIN_OPENSSL_VERSION

_MAX_TIMEOUT_SECONDS = 300
_HUMAN_OUTPUT_FORMATS = frozenset({OutputFormat.RICH, OutputFormat.RICH4})
DOCUMENT_FORMATS = frozenset({OutputFormat.HTML, OutputFormat.PDF})
FORMAT_CHOICES = " | ".join(f.value for f in OutputFormat)


@dataclass(frozen=True, slots=True)
class SelectedFiles:
    """Selected projections for a directory. None adds them to the full --output-dir bundle."""

    formats: tuple[OutputFormat, ...]
    directory: Path | None


type FormatSelection = OutputFormat | SelectedFiles


def select_output(
    formats: list[OutputFormat] | None,
    output: Path | None,
    output_dir: Path | None,
    *,
    default: OutputFormat = OutputFormat.RICH,
    theme: DocumentTheme = "white",
) -> tuple[FormatSelection, Path | None]:
    """Choose a single stream or a set of named files before starting the scan."""
    if output is not None and output_dir is not None:
        _fail("--output and --output-dir cannot be used together", EXIT_USAGE)
    requested = formats or [default]
    if theme == "black" and DOCUMENT_FORMATS.isdisjoint(requested):
        _fail("--theme black requires --format pdf or --format html", EXIT_USAGE)
    if len(requested) == 1 and (output is None or not output.is_dir()):
        return requested[0], output
    return _select_files(requested, output, output_dir), None


def _select_files(
    requested: list[OutputFormat], output: Path | None, output_dir: Path | None
) -> SelectedFiles:
    # Repetition selects file mode even if every flag maps to the same artifact.
    canonical = (OutputFormat.RICH4 if fmt is OutputFormat.RICH else fmt for fmt in requested)
    selected = tuple(dict.fromkeys(canonical))
    if output_dir is not None:
        return SelectedFiles(selected, None)
    directory = output or Path()
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        _fail(f"--output (-o) requires a directory for multiple formats: {exc}", EXIT_USAGE)
    return SelectedFiles(selected, directory)


def is_human_output(output_dir: Path | None, output_format: FormatSelection) -> bool:
    """Return whether a command writes a terminal report instead of a document."""
    return output_dir is None and output_format in _HUMAN_OUTPUT_FORMATS


def effective_quiet(quiet: bool, machine_format: bool, verbose: int) -> bool:
    """Compute the effective quiet flag for logging configuration.

    Machine formats (JSON/CBOM) auto-quiet when verbose is 0 to avoid log
    lines corrupting the single-document stdout contract.
    """
    return quiet or (machine_format and verbose == 0)


def configure_output_logging(
    output_dir: Path | None, fmt: FormatSelection, verbose: int, quiet: bool, json_logs: bool
) -> bool:
    """Keep diagnostics off document streams and return the mode for failure reports."""
    machine_format = not is_human_output(output_dir, fmt)
    start_run_logging(
        verbosity=verbose,
        json_logs=json_logs,
        quiet=effective_quiet(quiet, machine_format, verbose),
        log=None,
    )
    return machine_format


def _version_callback(value: bool) -> None:
    """Eager --version callback: print banner, exit 0.

    `is_eager=True` runs this during option parsing, before any
    subcommand resolution — without it Typer would try to dispatch a
    (missing) command before the callback fires.
    """
    if value:
        typer.echo(VERSION_BANNER)
        raise typer.Exit(code=EXIT_OK)


VersionOpt = Annotated[
    bool | None,
    typer.Option(
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show version and exit.",
    ),
]

TargetArg = Annotated[str, typer.Argument(help="Target host[:port], URL, or IP.")]
SshTargetArg = Annotated[
    str,
    typer.Argument(help="SSH endpoint: host[:port], bracketed IPv6, ssh://host, or sftp://host."),
]
IkeTargetArg = Annotated[
    str,
    typer.Argument(help="IKE endpoint: host[:port], bracketed IPv6, or ike://host."),
]
SniOpt = Annotated[
    str | None,
    typer.Option("--sni", help="SNI override (recommended for name-based virtual hosts)."),
]
OpenSSLOpt = Annotated[
    str | None,
    typer.Option("--openssl", help=f"Path to OpenSSL 3.5.x LTS (minimum {MIN_OPENSSL_VERSION})."),
]
LegacyOpenSSLOpt = Annotated[
    str | None,
    typer.Option("--legacy", help="Absolute path to OpenSSL 1.0.2u for TLS compatibility checks."),
]
SkipLegacyOpenSSLOpt = Annotated[
    bool,
    typer.Option(
        "--skip-legacy-openssl",
        help="Skip the optional OpenSSL 1.0.2u compatibility-cipher lane.",
    ),
]
StartTLSOpt = Annotated[
    StartTLSMode | None,
    typer.Option(
        "--starttls",
        # #931/#906: describe the supported LTS series, not a stale patch-level
        # pin. The option selects acquisition metadata; it does not assert that
        # a remote service accepts the upgrade:
        #
        #   CLI mode -> ScanTarget.starttls_mode -> shared OpenSSL argv
        #            -> canonical ScanResult -> Rich | JSON | JSONL | CBOM
        #
        # The capability gate owns the local OpenSSL version/group contract;
        # endpoint interoperability remains an observation in the result.
        help=(
            "Upgrade from the service's cleartext port before TLS "
            "(for example SMTP 587, not implicit TLS 465); "
            "handled by OpenSSL 3.5.x LTS."
        ),
        case_sensitive=False,
    ),
]
FormatOpt = Annotated[
    list[OutputFormat] | None,
    typer.Option(
        "--format",
        help=f"Output format: {FORMAT_CHOICES}. "
        "Repeat --format to write selected files to the current directory or -o DIR.",
        case_sensitive=False,
    ),
]
ThemeOpt = Annotated[
    DocumentTheme,
    typer.Option("--theme", help="Color theme for PDF and HTML reports.", case_sensitive=False),
]
DeterministicOpt = Annotated[
    bool,
    typer.Option(
        "--deterministic",
        help="CBOM: omit per-run identity (serial, timestamps, scan id) for a stable digest.",
    ),
]
# Keep the old spelling parseable for one deprecation cycle without advertising it in help.  Typer
# does not expose Click's ``hidden`` option in its public Option() signature, but OptionInfo carries
# the attribute through to TyperOption, where Click honors it.
_DEPRECATED_REPRODUCIBLE_OPTION = typer.Option(
    "--reproducible",
    help="Deprecated alias for --deterministic.",
)
_DEPRECATED_REPRODUCIBLE_OPTION.hidden = True
DeprecatedReproducibleOpt = Annotated[bool, _DEPRECATED_REPRODUCIBLE_OPTION]
TimeoutOpt = Annotated[
    int,
    typer.Option(
        "--timeout",
        help="Per-probe timeout in seconds.",
        min=1,
        max=_MAX_TIMEOUT_SECONDS,
    ),
]
RetryOnOpt = Annotated[
    str | None,
    typer.Option(
        "--retry-on",
        metavar="CATEGORY[,CATEGORY...]",
        help=(
            "Comma-separated retryable failure categories. Choices: "
            + ", ".join(RETRYABLE_CATEGORY_VALUES)
            + "."
        ),
    ),
]
RetriesOpt = Annotated[
    int,
    typer.Option("--retries", help="Additional retry attempts (max 3).", min=0, max=MAX_RETRIES),
]
RetryDelayOpt = Annotated[
    float,
    typer.Option(
        "--retry-delay",
        help="Seconds between retries (max 10).",
        min=0.0,
        max=MAX_RETRY_DELAY_SECONDS,
    ),
]
VerboseOpt = Annotated[
    int,
    typer.Option(
        "-v",
        "--verbose",
        "--v",
        "--vv",
        "--vvv",
        count=True,
        help=(
            "Verbosity aliases: -v/--v, -vv/--vv, -vvv/--vvv; --verbose is repeatable. "
            "-v is INFO, -vv is DEBUG, and -vvv adds Rich command detail and tracebacks."
        ),
    ),
]
JsonLogsOpt = Annotated[bool, typer.Option("--json-logs", help="Emit JSON-formatted logs.")]
QuietOpt = Annotated[bool, typer.Option("-q", "--quiet", help="Suppress non-error logs.")]
LogOpt = Annotated[
    Path | None,
    typer.Option(
        "--log",
        help="Capture this run's logs to a file (INFO and above; honors --json-logs). "
        "-q only affects stderr; the file always captures INFO and above. Default: logs go "
        "to stderr.",
    ),
]
OutputOpt = Annotated[
    Path | None,
    typer.Option(
        "--output",
        "-o",
        help="Write one format to a file or existing directory. "
        "With repeated --format, create a directory for only the requested files.",
    ),
]
OutputDirOpt = Annotated[
    Path | None,
    typer.Option(
        "--output-dir",
        help="Write JSON, CBOM, JSONL, CSV, Rich, Markdown and a manifest. "
        "Repeat --format to add reports. Docker includes breachsafe-pdf. "
        "From a checkout, run 'just report-tools'.",
    ),
]
CompactOpt = Annotated[
    bool,
    typer.Option(
        "--compact",
        help="Machine formats (--format json | cbom): emit minified single-line JSON. "
        "JSONL is always one object per line. Default: indented. No effect on --format rich/rich4.",
    ),
]
MinSeverityOpt = Annotated[
    Severity | None,
    typer.Option(
        "--min-severity",
        help="Rich/Rich4 output only: hide findings below this severity "
        "(critical | high | medium | low | info). Machine formats (json/cbom) stay complete.",
        case_sensitive=False,
    ),
]
IkeScanOpt = Annotated[
    str,
    typer.Option("--ike-scan", help="Path or command name for the stock ike-scan executable."),
]
NatTOpt = Annotated[
    bool,
    typer.Option(
        "--nat-t",
        help=(
            "Probe RFC 3947 NAT-T framing on UDP/4500 first; use the target port only as fallback."
        ),
    ),
]
NoLocalSessionsOpt = Annotated[
    bool,
    typer.Option(
        "--no-local-sessions",
        help="Skip the read-only lookup of installed ESP sessions on this client.",
    ),
]
StrongSwanLogsOpt = Annotated[
    list[Path] | None,
    typer.Option(
        "--strongswan-log",
        metavar="FILE",
        help="Read a completed swanctl --initiate transcript offline. Repeat for separate sessions on the same peer IP.",
    ),
]
VerifyMainOpt = Annotated[
    bool,
    typer.Option(
        "--verify-main",
        help="Verify the local Main Mode selection using dumpcap and tshark. Requires 127.0.0.1 and a distinct --source-port.",
    ),
]
SourcePortOpt = Annotated[
    int,
    typer.Option(
        "--source-port",
        help=(
            "UDP source port override. Default 0 requests an ephemeral port. "
            "Binding 500 may require privilege."
        ),
        min=0,
        max=65535,
    ),
]
