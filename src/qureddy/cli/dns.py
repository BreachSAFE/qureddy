# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Read a saved DNS snapshot through the shared report pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal

import typer

from qureddy.cli._errors import EXIT_USAGE, _fail
from qureddy.cli._help import _NO_WRAP_CONTEXT_SETTINGS, _SAMPLE_ROOT, _colorize_help_text
from qureddy.cli._options import OutputOpt, VerboseOpt  # noqa: TC001 -- Typer resolves options at runtime
from qureddy.cli._render import _commit_output, _render, managed_output, protect_inputs
from qureddy.cli.main import scan_app
from qureddy.core.errors import TargetParseError
from qureddy.core.models import OutputFormat
from qureddy.scanners.dns.report import import_dns

_DNS_EPILOG = _colorize_help_text(f"""\
EXAMPLES:

\b
qureddy scan dns {_SAMPLE_ROOT}/dns/snapshot.json -vvv
qureddy scan dns {_SAMPLE_ROOT}/dns/snapshot.json --format json -o dns-report.json

INPUT:

Supply a local JSON file with a domain and a dns array of TXT, MX, TLSA or RRSIG
observations. The command reads saved data only and makes no DNS queries.
Use scan email for mail policy interpretation.

OUTPUT:

Rich shows response status and reported DNSSEC separately. JSON includes
redacted observations, digests and RRSIG time status at capture. A time
window alone cannot verify a signature. Local DNSSEC chain validation and
numeric grading are outside this inventory.
""")

_DNSFormat = Annotated[
    Literal["rich4", "rich", "json"],
    typer.Option("--format", case_sensitive=False, help="Choose a terminal report or JSON."),
]


@scan_app.command("dns", epilog=_DNS_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_dns_cmd(
    snapshot: Annotated[Path, typer.Argument(help="Saved DNS snapshot (.json).")],
    fmt: _DNSFormat = "rich4",
    output: OutputOpt = None,
    compact: Annotated[bool, typer.Option("--compact", help="Write JSON on one line.")] = False,
    verbose: VerboseOpt = 0,
) -> None:
    """Inspect a saved DNS snapshot offline and show reported DNSSEC states."""
    try:
        if output is not None:
            protect_inputs(output, (snapshot.stat(),))
        result = import_dns(snapshot)
    except TargetParseError as exc:
        _fail(str(exc), EXIT_USAGE)
    except OSError:
        _fail("cannot read DNS snapshot or check output path", EXIT_USAGE)

    with managed_output(None, output) as stream:
        _render(result, OutputFormat(fmt), verbose, compact=compact, stream=stream)
        _commit_output(stream)
