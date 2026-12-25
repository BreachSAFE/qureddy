# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Email CLI → offline receipt import → shared output adapters."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from qureddy._branding import PROJECT_URL
from qureddy.cli._errors import EXIT_INTERNAL_ERROR, EXIT_USAGE, _fail
from qureddy.cli._help import _NO_WRAP_CONTEXT_SETTINGS, _OUTPUT_HELP_SECTION, _colorize_help_text
from qureddy.cli._options import (  # noqa: TC001 -- Typer resolves these options at runtime
    CompactOpt,
    DeterministicOpt,
    FormatOpt,
    MinSeverityOpt,
    OutputDirOpt,
    OutputOpt,
    VerboseOpt,
)
from qureddy.cli._render import _commit_output, _render, default_report_path, prepare_output
from qureddy.cli.main import scan_app
from qureddy.core.errors import CbomError, TargetParseError
from qureddy.core.models import OutputFormat, ScanResult
from qureddy.scanners.email.report import import_email

_EMAIL_EPILOG = _colorize_help_text(f"""\
EXAMPLES:

\b
# Inspect one recorded delivery from the repository root.
qureddy scan email qureddy.test --evidence tests/fixtures/email/delivery.json -vvv

\b
# Export a saved receipt to Prisma CSV, CycloneDX or DefectDojo.
qureddy scan email example.org --evidence mail.json --format csv -o mail.csv
qureddy scan email example.org --evidence mail.json --format cbom -o mail.cdx.json
qureddy scan email example.org --evidence mail.json --format nuclei -o mail.jsonl

\b
# Keep the same scan ID across the standard bundle.
qureddy scan email example.org --evidence mail.json --output-dir ./reports

{_OUTPUT_HELP_SECTION}

INPUT AND COVERAGE:

Supply a normalized JSON receipt up to 4 MiB with a delivery, Google Postmaster
rates or compliance data, or both. Use the From or Postmaster domain without a port.
Use local.dkim for one signature or a list of up to 32, including delegated
signers. For unsigned mail use [] with local.author_domain and local.message_sha256.
Omit local.dkim when signature examination is unknown.
For local.transport.outcome use encrypted, plaintext, starttls_unavailable,
starttls_failed or unknown. Only a recorded TLS version and cipher together
can establish the session negotiation. An absent session has no result.
For Google, supply normalized postmaster data or a saved postmaster_v2 export
with domain, DAILY request and pages, and optional compliance response.
Only rate metrics are supported. Use JSON for coverage when CSV or Nuclei
has no findings. Exclude credentials and message contents.
The command trusts saved verifier results. It makes no DNS, SMTP or Google
requests. A single delivery cannot establish a domain QuScore.

PDF and HTML require breachsafe-pdf on PATH. Without -o they write report.pdf
or report.html in the current directory. Export Nuclei and PDF/HTML separately
from the standard bundle.

EXIT CODES:

\b
0   Report written
3   Required report converter unavailable
4   Invalid domain, receipt, options or output path
70  Rendering or output commit failed

Project: {PROJECT_URL}
""")


def _import_receipt(domain: str, evidence: Path, destination: Path | None) -> ScanResult:
    """Report input failures without echoing untrusted receipt fields."""
    try:
        if destination and (
            destination.resolve() == evidence.resolve()
            or (destination.exists() and destination.samefile(evidence))
        ):
            _fail("output must differ from the input receipt", EXIT_USAGE)
        return import_email(domain, evidence)
    except TargetParseError as exc:
        _fail(str(exc), EXIT_USAGE)
    except OSError:
        _fail("cannot read email receipt or resolve output path", EXIT_USAGE)
    except ValueError:
        # Includes Pydantic ValidationError. Its context may contain raw mail.
        _fail("invalid mail domain or email receipt", EXIT_USAGE)


@scan_app.command("email", epilog=_EMAIL_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_email_cmd(
    domain: Annotated[str, typer.Argument(help="Author or Postmaster domain in the receipt.")],
    evidence: Annotated[
        Path, typer.Option("--evidence", help="Saved email receipt in QuReddy JSON format.")
    ],
    fmt: FormatOpt = OutputFormat.RICH4,
    output: OutputOpt = None,
    output_dir: OutputDirOpt = None,
    compact: CompactOpt = False,
    deterministic: DeterministicOpt = False,
    min_severity: MinSeverityOpt = None,
    verbose: VerboseOpt = 0,
) -> None:
    """Inspect saved DKIM, SMTP and Google Postmaster evidence offline."""
    destination = output or (default_report_path(fmt) if output_dir is None else None)
    result = _import_receipt(domain, evidence, destination)
    stream = prepare_output(output_dir, output)
    try:
        _render(
            result,
            fmt,
            verbose,
            compact=compact,
            stream=stream,
            output_dir=output_dir,
            protected_input=evidence,
            min_severity=min_severity,
            reproducible=deterministic,
        )
        _commit_output(stream)
    except CbomError as exc:
        _fail(f"internal error rendering output: {exc}", EXIT_INTERNAL_ERROR)
    finally:
        if stream is not None:
            stream.close()
