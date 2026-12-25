# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Email CLI → local messages and receipts → shared output adapters."""

from __future__ import annotations

import io
import os
import sys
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
    InboxOpt,
    MinSeverityOpt,
    OfflineOpt,
    OutputDirOpt,
    OutputOpt,
    VerboseOpt,
)
from qureddy.cli._render import _commit_output, _render, default_report_path, prepare_output
from qureddy.cli.main import scan_app
from qureddy.collectors.inbox import InboxError, fetch_inbox
from qureddy.core.errors import CbomError, TargetParseError
from qureddy.core.models import OutputFormat, ScanResult
from qureddy.scanners.email.detect import resolve_input
from qureddy.scanners.email.report import import_email

_EvidenceOpt = Annotated[
    Path | None, typer.Option("--evidence", help="Supply the input file or - instead of FILE.")
]
_KeyOpt = Annotated[
    Path | None, typer.Option("--dkim-key", help="Saved RSA DKIM TXT response (.txt or .wire).")
]

_EMAIL_EPILOG = _colorize_help_text(f"""\
EXAMPLES:

\b
# Infer the author from the message or the domain from a receipt.
qureddy --email message.eml
qureddy --email tests/fixtures/email/delivery.eml --dkim-key tests/fixtures/email/delivery-key.txt
qureddy scan email tests/fixtures/email/delivery.json -vvv

\b
# Check an expected From domain or read the message from stdin.
qureddy scan email example.org message.eml
qureddy --email sender@example.org < message.eml
qureddy scan email - < message.eml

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

Read one .eml message or saved JSON file up to 4 MiB. Use - for a piped message.
A domain or mailbox checks only the From domain. For a Postmaster-only report
it checks the provider domain. Supply a file or redirect a message to stdin.
Message headers declare DKIM metadata. Use --dkim-key to check RSA-SHA256
against a saved public key. This check establishes neither DNS trust nor TLS.
A JSON receipt can include a delivery, Google Postmaster data or both.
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
4   Invalid domain, input, options or output path
70  Rendering or output commit failed

Project: {PROJECT_URL}
""")


def _stdin_identity() -> os.stat_result | None:
    """Protect a redirected regular file as well as a named input. Pipes need no path."""
    if sys.stdin.isatty():
        _fail("supply a .eml or JSON file, or pipe a message to stdin", EXIT_USAGE)
    try:
        return os.fstat(sys.stdin.fileno())
    except io.UnsupportedOperation:
        return None  # An in-memory stream has no file to overwrite.


def _import_input(
    target: str, source: Path | None, destination: Path | None, key: Path | None
) -> tuple[ScanResult, tuple[os.stat_result, ...]]:
    """Keep untrusted mail and local parts out of every failure diagnostic."""
    try:
        domain, path = resolve_input(target, source)
        message = path.stat() if path else _stdin_identity()
        identities: tuple[os.stat_result, ...] = (message,) if message else ()
        if key is not None:
            identities += (key.stat(),)
        if (
            destination
            and destination.exists()
            and any(os.path.samestat(destination.stat(), item) for item in identities)
        ):
            _fail("output must differ from the email inputs", EXIT_USAGE)
        return import_email(domain, path or sys.stdin.buffer, key_file=key), identities
    except TargetParseError as exc:
        _fail(str(exc), EXIT_USAGE)
    except OSError:
        _fail("cannot read email input or resolve output path", EXIT_USAGE)
    except ValueError:
        _fail("invalid mail domain or email receipt", EXIT_USAGE)


def _import_inbox(
    inbox_url: str, target: str, key: Path | None
) -> tuple[list[ScanResult], tuple[os.stat_result, ...]]:
    """Fetch and process messages from an inbox URL."""
    try:
        results = []
        for msg in fetch_inbox(inbox_url):
            # Extract domain from message From header or use target as fallback
            from_header = msg.message.get("From", "")
            if "@" in from_header:
                # Extract domain from email address
                domain = from_header.split("@")[-1].split(">")[0].strip()
            else:
                domain = target if target != "-" else "unknown"

            result = import_email(domain, io.BytesIO(msg.raw), key_file=key)
            results.append(result)

        if not results:
            _fail("no messages found in inbox", EXIT_USAGE)

        # Return first result for now (batch processing can be added later)
        return results, ()
    except InboxError as exc:
        _fail(str(exc), EXIT_USAGE)
    except TargetParseError as exc:
        _fail(str(exc), EXIT_USAGE)


@scan_app.command("email", epilog=_EMAIL_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_email_cmd(
    target: Annotated[str, typer.Argument(help="Message, receipt, -, domain or mailbox.")],
    file: Annotated[Path | None, typer.Argument(help="Optional .eml or JSON input.")] = None,
    evidence: _EvidenceOpt = None,
    dkim_key: _KeyOpt = None,
    inbox: InboxOpt = None,
    offline: OfflineOpt = False,
    fmt: FormatOpt = OutputFormat.RICH4,
    output: OutputOpt = None,
    output_dir: OutputDirOpt = None,
    compact: CompactOpt = False,
    deterministic: DeterministicOpt = False,
    min_severity: MinSeverityOpt = None,
    verbose: VerboseOpt = 0,
) -> None:
    """Inspect a message or saved DKIM, SMTP and Postmaster evidence offline."""
    if file and evidence:
        _fail("supply only one input file", EXIT_USAGE)
    if inbox and (file or evidence):
        _fail("--inbox cannot be combined with file or --evidence inputs", EXIT_USAGE)
    if offline and inbox:
        _fail("--offline mode processes local files only; incompatible with --inbox", EXIT_USAGE)
    destination = output or (default_report_path(fmt) if output_dir is None else None)

    # Handle inbox collection
    if inbox:
        results, inputs = _import_inbox(inbox, target, dkim_key)
        # Process all messages from inbox
        for i, result in enumerate(results):
            stream = prepare_output(output_dir, output)
            try:
                if verbose and len(results) > 1:
                    typer.echo(f"\n━━━ Message {i + 1}/{len(results)} ━━━", err=True)
                _render(
                    result,
                    fmt,
                    verbose,
                    compact=compact,
                    stream=stream,
                    output_dir=output_dir,
                    protected_inputs=inputs,
                    min_severity=min_severity,
                    reproducible=deterministic,
                )
                _commit_output(stream)
            except CbomError as exc:
                _fail(f"internal error rendering output: {exc}", EXIT_INTERNAL_ERROR)
            finally:
                if stream is not None:
                    stream.close()
        return

    result, inputs = _import_input(target, file or evidence, destination, dkim_key)
    stream = prepare_output(output_dir, output)
    try:
        _render(
            result,
            fmt,
            verbose,
            compact=compact,
            stream=stream,
            output_dir=output_dir,
            protected_inputs=inputs,
            min_severity=min_severity,
            reproducible=deterministic,
        )
        _commit_output(stream)
    except CbomError as exc:
        _fail(f"internal error rendering output: {exc}", EXIT_INTERNAL_ERROR)
    finally:
        if stream is not None:
            stream.close()
