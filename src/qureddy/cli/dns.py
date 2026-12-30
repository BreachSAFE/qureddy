# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Snapshot or mail domain → DNS inventory → shared reports and bundles."""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer

from qureddy.cli._errors import EXIT_TARGET_FAILED, EXIT_USAGE, _fail
from qureddy.cli._help import (
    _NO_WRAP_CONTEXT_SETTINGS,
    _OUTPUT_HELP_SECTION,
    _SAMPLE_ROOT,
    _colorize_help_text,
)
from qureddy.cli._options import (
    CompactOpt,
    DeterministicOpt,
    FormatOpt,
    MinSeverityOpt,
    OutputDirOpt,
    OutputOpt,
    ThemeOpt,
    VerboseOpt,
    select_output,
)
from qureddy.cli._render import _render, protect_inputs, report_destination, report_output
from qureddy.cli.main import scan_app
from qureddy.core.errors import TargetParseError
from qureddy.core.models import OutputFormat
from qureddy.core.target_models import domain_from_origin
from qureddy.scanners.dns.report import check_dns, import_dns

if TYPE_CHECKING:
    from qureddy.core.models import ScanResult

_DNS_EPILOG = _colorize_help_text(f"""\
EXAMPLES:

\b
qureddy scan dns example.org -vvv
qureddy scan dns https://example.org/ --format json
qureddy scan dns example.org --format jsonl --format cbom -o dns-reports
qureddy scan dns example.org --output-dir dns-bundle --format html --format pdf
qureddy scan dns {_SAMPLE_ROOT}/dns/snapshot.json --offline -vvv
qureddy scan dns {_SAMPLE_ROOT}/dns/snapshot.json --format json -o dns-report.json

INPUT:

An HTTP(S) URL containing only a domain selects that exact host. QuReddy
does not visit the URL. Use a domain without a port, path, query or credentials.

QuReddy requests TXT, CAA and MX records, then SMTP TLSA records for up to
eight mail routes, including third-party hosts. It opens no SMTP connection.
Docker includes Unbound and queries public DNS authorities directly.
For private DNS, set QUREDDY_DNS_MODE=forward to use your network's DNS
servers. Native installs use Unbound when available and forward by default.
Without Unbound, system DNS provides publication evidence only.

QUREDDY_DNS_MODE=recursive selects direct public recursion, forward requires
Unbound with your network's DNS servers and system skips validation.
A configured validator takes precedence. Offline files never start a resolver.

To delegate validation, run a trusted recursive DNS-over-TLS resolver on
127.0.0.1. Put its port and trusted certificate name in
~/.config/qureddy/dns-validator.json or, when XDG_CONFIG_HOME is set,
$XDG_CONFIG_HOME/qureddy/dns-validator.json. Use exactly these fields.

\b
{{"port":853,"validator_name":"resolver.example.com"}}

Both scan dns and scan email use this resolver for ordinary domains.
A failed lookup never retries through system DNS. A verified NSEC3
Opt-Out span establishes an insecure DNSSEC path. Check optout_span,
ds_queries and dnskey_queries on the affected DNS evidence in JSON.

For .test domains, configure the loopback service in test-dns.json. Use
dnskey for direct signature checks or validator_name for a trusted local
DNS-over-TLS resolver. A failed TLS connection leaves the lookup unavailable.

A JSON snapshot contains a domain and a dns array of TXT, CAA, MX, TLSA or RRSIG
observations. Files always stay offline. Use ./NAME for an explicit path or
--offline to require a saved file. Use scan email to examine message or delivery evidence.

ASSESSMENT:

The DNS policy QuScore covers SPF, DMARC, MTA-STS publication, TLS-RPT,
DANE publication, CAA and DNSSEC. Direct publication covers five controls
worth 375 units. DNSSEC and DANE add 225 possible units. Only a complete
seven-control assessment earns a QuScore. A gap leaves the grade open.
A signature time window alone cannot verify a DNSSEC chain. The score
does not assess SMTP transport, delivery or quantum readiness.

{_OUTPUT_HELP_SECTION}

JSON, JSONL, SARIF and CBOM retain redacted DNS observations even when
there are no findings. In that case CSV contains only its header and
Nuclei and OCSF emit no events.
""")


def _snapshot_path(source: str, *, offline: bool) -> Path | None:
    """Existing files, dangling links and explicit paths always remain file inputs."""
    path = Path(source)
    if offline or path.name != source or source.lower().endswith(".json"):
        return path
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    return path


def _read_input(
    source: str, output: Path | None, *, offline: bool
) -> tuple[ScanResult, tuple[os.stat_result, ...]]:
    """Treat an explicit web origin as a host, never as a filesystem path."""
    if host := domain_from_origin(source):
        if offline:
            raise TargetParseError("--offline requires a saved DNS snapshot")
        return check_dns(host), ()
    path = _snapshot_path(source, offline=offline)
    if path is None:
        return check_dns(source), ()
    inputs = (path.stat(),)
    if output is not None:
        protect_inputs(output, inputs)
    return import_dns(path), inputs


@scan_app.command("dns", epilog=_DNS_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_dns_cmd(
    source: Annotated[str, typer.Argument(help="Mail domain or saved DNS snapshot.")],
    formats: FormatOpt = None,
    theme: ThemeOpt = "white",
    output: OutputOpt = None,
    output_dir: OutputDirOpt = None,
    compact: CompactOpt = False,
    deterministic: DeterministicOpt = False,
    min_severity: MinSeverityOpt = None,
    offline: Annotated[bool, typer.Option("--offline", help="Read a saved file only.")] = False,
    verbose: VerboseOpt = 0,
) -> None:
    """Read published mail DNS records or inspect a saved DNS snapshot."""
    fmt, output = select_output(
        formats, output, output_dir, default=OutputFormat.RICH4, theme=theme
    )
    destination = report_destination(fmt, output, output_dir)
    with report_output(output_dir, output) as stream:
        try:
            result, inputs = _read_input(source, destination, offline=offline)
        except TargetParseError as exc:
            _fail(str(exc), EXIT_USAGE)
        except OSError:
            _fail("cannot read DNS input or check output path", EXIT_USAGE)
        _render(
            result,
            fmt,
            verbose,
            theme=theme,
            compact=compact,
            stream=stream,
            output_dir=output_dir,
            protected_inputs=inputs,
            min_severity=min_severity,
            reproducible=deterministic,
        )
    if result.summary.failure_category:
        raise typer.Exit(EXIT_TARGET_FAILED)
