# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Canonical CLI option declarations, one `Annotated` alias per option.

Module-level Annotated aliases compress the Typer option surface so
each command body stays under the 50-line ceiling. Each `OptT` is the
single canonical declaration of one CLI option.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from qureddy._branding import VERSION_BANNER
from qureddy.cli._errors import EXIT_OK
from qureddy.core.models import OutputFormat, Severity
from qureddy.core.retry import MAX_RETRIES, MAX_RETRY_DELAY_SECONDS, RETRYABLE_CATEGORY_VALUES
from qureddy.scanners.tls.connection import StartTLSMode

_MAX_TIMEOUT_SECONDS = 300
_HUMAN_OUTPUT_FORMATS = frozenset({OutputFormat.RICH, OutputFormat.RICH4})
FORMAT_CHOICES = " | ".join(f.value for f in OutputFormat)


def is_human_output(output_dir: Path | None, output_format: OutputFormat) -> bool:
    """Return whether a command writes a terminal report instead of a document."""
    return output_dir is None and output_format in _HUMAN_OUTPUT_FORMATS


def effective_quiet(quiet: bool, machine_format: bool, verbose: int) -> bool:
    """Compute the effective quiet flag for logging configuration.

    Machine formats (JSON/CBOM) auto-quiet when verbose is 0 to avoid log
    lines corrupting the single-document stdout contract.
    """
    return quiet or (machine_format and verbose == 0)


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
    str | None, typer.Option("--openssl", help="Path to an OpenSSL 3.5.x LTS binary.")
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
    OutputFormat,
    # Issue #266: this string had drifted out of sync with OutputFormat
    # (which already has RICH/JSON/CBOM) — the auto-generated metavar
    # showed "--format <rich|json|cbom>" right next to a description
    # that only listed two of the three, contradicting itself in the
    # same line of --help output.
    # Issue #266 item 4: --format is single-value; passing it twice
    # silently keeps the last one (standard Click behavior for a
    # non-multiple Option) — documented here rather than left as a
    # silent footgun for a scripted second --format elsewhere in a
    # command line.
    typer.Option(
        "--format",
        help=f"Output format: {FORMAT_CHOICES} (repeat to override; last wins).",
        case_sensitive=False,
    ),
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
        help="Write the rendered document to a file instead of standard output "
        "(stdout stays clean; exit codes unchanged). A path that cannot be opened exits 4.",
    ),
]
OutputDirOpt = Annotated[
    Path | None,
    typer.Option(
        "--output-dir",
        help="Write the standard bundle (JSON, CBOM, JSONL, CSV, Rich and Markdown).",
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
SourcePortOpt = Annotated[
    int,
    typer.Option(
        "--source-port",
        help=(
            "UDP source port override. Default 0 selects 500 direct or 4500 with NAT-T; "
            "binding 500 may require privilege."
        ),
        min=0,
        max=65535,
    ),
]
InboxOpt = Annotated[
    str | None,
    typer.Option(
        "--inbox",
        help=(
            "Collect messages from an inbox URL: MailHog HTTP (http://host:8025) "
            "or IMAPS (imaps://user:pass@host:993)."
        ),
    ),
]
OfflineOpt = Annotated[
    bool,
    typer.Option(
        "--offline",
        help="Process .eml files only; skip all DNS lookups (SPF, DMARC, DKIM, MTA-STS).",
    ),
]
