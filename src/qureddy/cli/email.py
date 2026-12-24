# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Email CLI → offline receipt import → standard buffered output."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal

import typer
from pydantic import ValidationError

from qureddy.cli._errors import EXIT_USAGE, _fail
from qureddy.cli._help import _NO_WRAP_CONTEXT_SETTINGS
from qureddy.cli._options import CompactOpt, OutputOpt, VerboseOpt  # noqa: TC001 -- Typer resolves these aliases at runtime
from qureddy.cli._render import _commit_output, _render, prepare_output
from qureddy.cli.main import scan_app
from qureddy.core.errors import TargetParseError
from qureddy.core.models import OutputFormat
from qureddy.scanners.email.report import import_email


@scan_app.command("email", context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_email_cmd(
    domain: Annotated[str, typer.Argument(help="Signing domain in the saved receipt.")],
    evidence: Annotated[
        Path, typer.Option("--evidence", help="Sanitized audit JSON from the offline email lab.")
    ],
    fmt: Annotated[Literal["rich4", "rich", "json"], typer.Option("--format")] = "rich4",
    output: OutputOpt = None,
    compact: CompactOpt = False,
    verbose: VerboseOpt = 0,
) -> None:
    """Inspect saved DKIM and Postmaster evidence offline. No network requests."""
    try:
        if output and (
            output.resolve() == evidence.resolve()
            or (output.exists() and output.samefile(evidence))
        ):
            _fail("output must differ from the input receipt", EXIT_USAGE)
        result = import_email(domain, evidence)
    except TargetParseError as exc:
        _fail(str(exc), EXIT_USAGE)
    except ValidationError, OSError, ValueError:
        # Invalid inputs can contain raw mail and tokens. Never echo the offending bytes.
        _fail("invalid mail domain or unreadable email receipt", EXIT_USAGE)
    stream = prepare_output(None, output)
    try:
        _render(result, OutputFormat(fmt), verbose, compact=compact, stream=stream)
        _commit_output(stream)
    finally:
        if stream is not None:
            stream.close()
