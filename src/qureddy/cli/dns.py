# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Route a snapshot or a mail domain through one DNS report."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Literal

import typer

from qureddy.cli._errors import EXIT_TARGET_FAILED, EXIT_USAGE, _fail
from qureddy.cli._help import _NO_WRAP_CONTEXT_SETTINGS, _SAMPLE_ROOT, _colorize_help_text
from qureddy.cli._options import OutputOpt, VerboseOpt  # noqa: TC001 -- Typer resolves options at runtime
from qureddy.cli._render import _commit_output, _render, managed_output, protect_inputs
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
qureddy scan dns {_SAMPLE_ROOT}/dns/snapshot.json --offline -vvv
qureddy scan dns {_SAMPLE_ROOT}/dns/snapshot.json --format json -o dns-report.json

INPUT:

An HTTP(S) URL containing only a domain selects that exact host. QuReddy
does not visit the URL. Use a domain without a port, path, query or credentials.

QuReddy requests TXT, MX and SMTP TLSA records for up to eight mail routes,
including third-party hosts. It opens no SMTP connection. The default system
resolver leaves DNSSEC trust indeterminate.

To delegate validation, run a trusted recursive DNS-over-TLS resolver on
127.0.0.1. Put its port and trusted certificate name in
~/.config/qureddy/dns-validator.json or, when XDG_CONFIG_HOME is set,
$XDG_CONFIG_HOME/qureddy/dns-validator.json. Use exactly these fields.

\b
{{"port":853,"validator_name":"resolver.example.com"}}

Both scan dns and scan email use this resolver for ordinary domains.
A failed lookup never retries through system DNS.

For .test domains, configure the loopback service in test-dns.json. Use
dnskey for direct signature checks or validator_name for a trusted local
DNS-over-TLS resolver. A failed TLS connection leaves the lookup unavailable.

A JSON snapshot contains a domain and a dns array of TXT, MX, TLSA or RRSIG
observations. Files always stay offline. Use ./NAME for an explicit path or
--offline to require a saved file. Use scan email for mail policy interpretation.

OUTPUT:

Rich shows response status and reported DNSSEC separately. JSON includes
redacted observations, digests and RRSIG time status at capture. A time
window alone cannot verify a signature. Local chain validation and numeric
grading are outside this inventory.
""")

_DNSFormat = Annotated[
    Literal["rich4", "rich", "json"],
    typer.Option("--format", case_sensitive=False, help="Choose a terminal report or JSON."),
]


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


def _read_input(source: str, output: Path | None, *, offline: bool) -> ScanResult:
    """Treat an explicit web origin as a host, never as a filesystem path."""
    if host := domain_from_origin(source):
        if offline:
            raise TargetParseError("--offline requires a saved DNS snapshot")
        return check_dns(host)
    path = _snapshot_path(source, offline=offline)
    if path is None:
        return check_dns(source)
    if output is not None:
        protect_inputs(output, (path.stat(),))
    return import_dns(path)


@scan_app.command("dns", epilog=_DNS_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_dns_cmd(
    source: Annotated[str, typer.Argument(help="Mail domain or saved DNS snapshot.")],
    fmt: _DNSFormat = "rich4",
    output: OutputOpt = None,
    compact: Annotated[bool, typer.Option("--compact", help="Write JSON on one line.")] = False,
    offline: Annotated[bool, typer.Option("--offline", help="Read a saved file only.")] = False,
    verbose: VerboseOpt = 0,
) -> None:
    """Read published mail DNS records or inspect a saved DNS snapshot."""
    try:
        result = _read_input(source, output, offline=offline)
    except TargetParseError as exc:
        _fail(str(exc), EXIT_USAGE)
    except OSError:
        _fail("cannot read DNS input or check output path", EXIT_USAGE)

    with managed_output(None, output) as stream:
        _render(result, OutputFormat(fmt), verbose, compact=compact, stream=stream)
        _commit_output(stream)
    if result.summary.failure_category:
        raise typer.Exit(EXIT_TARGET_FAILED)
