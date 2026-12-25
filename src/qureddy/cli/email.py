# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Mail policy, local messages and receipts → one report pipeline."""

from __future__ import annotations

import getpass
import io
import os
import stat
import sys
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO, Annotated

import typer

from qureddy._branding import PROJECT_URL
from qureddy.cli._errors import EXIT_INTERNAL_ERROR, EXIT_TARGET_FAILED, EXIT_USAGE, _fail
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
from qureddy.cli._render import (
    _commit_output,
    _render,
    default_report_path,
    prepare_output,
    protect_inputs,
)
from qureddy.cli.main import scan_app
from qureddy.core.errors import CbomError, TargetParseError
from qureddy.core.models import OutputFormat, ScanResult
from qureddy.scanners.email.detect import INPUT_HINT, resolve_input
from qureddy.scanners.email.profile import EmailProfile
from qureddy.scanners.email.report import check_inbox, check_publisher, import_email

_EvidenceOpt = Annotated[
    Path | None, typer.Option("--evidence", help="Supply the input file or - instead of FILE.")
]
_InboxOpt = Annotated[
    str | None,
    typer.Option("--inbox", help="Collect an original from a dedicated IMAPS or MailHog inbox."),
]
_OfflineOpt = Annotated[
    bool,
    typer.Option(
        "--offline",
        help="Disable DNS, logo retrieval and configured profiles. Use explicit inputs only.",
    ),
]
_KeyOpt = Annotated[
    Path | None,
    typer.Option("--dkim-key", help="Saved RSA or Ed25519 DKIM TXT response (.txt or .wire)."),
]

_EMAIL_EPILOG = _colorize_help_text(f"""\
EXAMPLES:

\b
# Read public email policy with no input files. A saved profile takes precedence.
qureddy scan email example.org
qureddy scan example.org
qureddy scan email message.eml --offline

\b
# Collect the latest matching original, verify signatures and check policy.
QUREDDY_EMAIL_USER=audit@example.org qureddy scan email example.org --inbox imaps://mail.example.org:993 --vvv
qureddy scan email qureddy.test --inbox http://127.0.0.1:8025 --vvv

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

Use --inbox or set QUREDDY_EMAIL_INBOX for a dedicated IMAPS or MailHog
inbox. IMAPS prompts for the dedicated account's app password over a terminal
after TLS validation. Set QUREDDY_EMAIL_USER to the inbox login. Do not put
credentials in URLs. QuReddy reads one recent message matching the author
domain and uses DNS to obtain DKIM and ARC keys. No message is sent.
Inbox TLS does not establish SMTP transport. Files and pipes stay local.

A bare domain checks SPF, DMARC, MTA-STS, TLS-RPT and default BIMI TXT records.
DMARC can inherit policy from an ancestor. A submission host is checked as
written. No SMTP connection, private provider API or MTA-STS policy fetch
occurs. DNS alone cannot grade a delivery.

Live domain and inbox checks may retrieve one advertised BIMI logo over
public HTTPS for static SVG Tiny PS checks. Branding earns no QuScore points.
Use --offline with a saved receipt or message to disable network access.

Read one .eml message or saved JSON file up to 4 MiB. Use - for a piped message.
Piped messages take precedence over configured domain files. With no pipe,
QUREDDY_EMAIL_DIR selects one DOMAIN.json or DOMAIN.eml and optional saved
keys/SELECTOR._domainkey.SIGNER.txt or .wire public responses. The domain
must match the author or report. --offline uses explicit inputs only. Use ./NAME
to read a file with the same name. A mailbox checks only the domain.
For a Postmaster-only report the expected domain checks the provider domain.
Message headers declare DKIM metadata. Use --dkim-key to check a saved key
against RSA-SHA256 or Ed25519-SHA256 (OpenSSL 3.5) signatures.
This check establishes neither DNS trust nor TLS.
ARC checks the latest message signature and all seals with matching saved
RSA-SHA256 keys. S/MIME and OpenPGP results describe only MIME declarations.
For the documented samples see docs/reference/email-profiles.md.
JSON may include local or deliveries, DNS records, a saved MTA-STS policy,
a trusted Exchange export, and Google Postmaster data. A delivery batch
reports each score and highlights the highest-priority observed outcome.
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
Saved messages and receipts never trigger DNS. Imported verifier results are
trusted. QuScore grades only the saved delivery, SMTP hop or verified message.
Policy, provider and inconclusive evidence include status and limitations.
A single delivery cannot establish a domain QuScore.

PDF and HTML require a compatible breachsafe-pdf. Email PDF also requires
Poppler pdftotext to validate the header. Without -o they write report.pdf
or report.html in the current directory. Export Nuclei and PDF/HTML separately
from the standard bundle.

EXIT CODES:

\b
0   Report written
2   Inbox collection failed or policy DNS results unavailable
3   Required report converter unavailable
4   Invalid domain, input, options or output path
70  Rendering or output commit failed

Project: {PROJECT_URL}
""")


def _stdin_identity() -> os.stat_result | None:
    """Protect a redirected regular file as well as a named input. Pipes need no path."""
    if sys.stdin.isatty():
        _fail(INPUT_HINT, EXIT_USAGE)
    try:
        return os.fstat(sys.stdin.fileno())
    except io.UnsupportedOperation:
        return None  # An in-memory stream has no file to overwrite.


def _input_identities(path: Path | None, key: Path | None) -> tuple[os.stat_result, ...]:
    """Check both file identities before a report can replace either input."""
    message = path.stat() if path else _stdin_identity()
    inputs = [message] if message else []
    if key is not None:
        inputs.append(key.stat())
    return tuple(inputs)


def _destination(fmt: OutputFormat, output: Path | None, directory: Path | None) -> Path | None:
    """Bundle members are checked together when their names become available."""
    if directory is not None:
        return output
    return output or default_report_path(fmt)


def _has_redirected_input() -> bool:
    """Pipes and files are authoritative even on EOF. A terminal has no message."""
    if sys.stdin.isatty():
        return False
    try:
        mode = os.fstat(sys.stdin.fileno()).st_mode
    except io.UnsupportedOperation:
        # Embedded callers can pass an in-memory stream without a file descriptor.
        stream = sys.stdin.buffer
        return not isinstance(stream, io.BytesIO) or bool(stream.getbuffer().nbytes)
    return not stat.S_ISCHR(mode)


def _configured_profile(*, offline: bool) -> EmailProfile | None:
    """Explicit-only mode must not inspect the environment or configured directory."""
    if offline:
        return None
    location = os.environ.get("QUREDDY_EMAIL_DIR")
    return EmailProfile(Path(location)) if location else None


def _bare_domain(path: Path | None, source: Path | None) -> bool:
    """Never use the network in response to a file, an explicit dash or a pipe."""
    return path is None and source is None and not _has_redirected_input()


def _local_input(
    domain: str | None, path: Path | None, key: Path | None, profile: EmailProfile | None
) -> tuple[ScanResult, tuple[os.stat_result, ...]]:
    """Bind saved signing keys to the same output protections as the message."""
    identities = _input_identities(path, key)
    result = import_email(domain, path or sys.stdin.buffer, key_file=key, profile=profile)
    if profile:
        identities += tuple(file.stat() for file in profile.used_keys)
    return result, identities


def _app_password() -> str:
    """Refuse an echoed password or an implicit read from piped message bytes."""
    if not sys.stdin.isatty():
        raise TargetParseError("IMAPS requires a terminal for the inbox app password")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = getpass.getpass("Dedicated IMAP inbox app password: ")
        except getpass.GetPassWarning, EOFError, OSError:
            raise TargetParseError("cannot prompt for IMAP app password") from None
    if not value or any(char in value for char in "\r\n\x00"):
        raise TargetParseError("expected an IMAP app password")
    return value


def _live_input(domain: str, endpoint: str) -> ScanResult:
    """The inbox URL and account never appear in the scan target or diagnostics."""
    try:
        return check_inbox(
            domain, endpoint, user=os.environ.get("QUREDDY_EMAIL_USER", ""), password=_app_password
        )
    except OSError:
        _fail("cannot collect a matching original from the configured inbox", EXIT_TARGET_FAILED)


def _explicit_inbox(
    inbox: str, domain: str | None, key: Path | None, *, offline: bool
) -> ScanResult:
    """An explicit live source must be unambiguous before contacting a service."""
    if not domain or offline or key or not inbox:
        _fail("--inbox requires a domain without files, pipes, --dkim-key or --offline", EXIT_USAGE)
    return _live_input(domain, inbox)


def _domain_result(domain: str, key: Path | None, *, offline: bool) -> ScanResult:
    """A configured inbox applies only to an explicit domain without local inputs."""
    if offline or key:
        _fail(INPUT_HINT, EXIT_USAGE)
    inbox = os.environ.get("QUREDDY_EMAIL_INBOX")
    return _live_input(domain, inbox) if inbox else check_publisher(domain)


def _import_input(
    target: str,
    source: Path | None,
    destination: Path | None,
    key: Path | None,
    *,
    offline: bool,
    inbox: str | None = None,
) -> tuple[ScanResult, tuple[os.stat_result, ...]]:
    """Keep untrusted mail and local parts out of every failure diagnostic."""
    try:
        domain, path = resolve_input(target, source)
        bare = domain if _bare_domain(path, source) else None
        if inbox is not None:
            return _explicit_inbox(inbox, bare, key, offline=offline), ()
        profile = _configured_profile(offline=offline)
        if bare:
            if profile is None:
                return _domain_result(bare, key, offline=offline), ()
            path = profile.domain_file(bare)
        result, identities = _local_input(domain, path, key, profile)
        if destination:
            protect_inputs(destination, identities)
        return result, identities
    except TargetParseError as exc:
        _fail(str(exc), EXIT_USAGE)
    except OSError:
        _fail("cannot read email input or resolve output path", EXIT_USAGE)
    except ValueError:
        _fail("invalid mail domain or email receipt", EXIT_USAGE)


@contextmanager
def _report_output(output_dir: Path | None, output: Path | None) -> Iterator[IO[str] | None]:
    """Commit only a completely rendered report, including a failed collection report."""
    stream = prepare_output(output_dir, output)
    try:
        yield stream
        _commit_output(stream)
    except CbomError as exc:
        _fail(f"internal error rendering output: {exc}", EXIT_INTERNAL_ERROR)
    finally:
        if stream is not None:
            stream.close()


@scan_app.command("email", epilog=_EMAIL_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_email_cmd(
    target: Annotated[str, typer.Argument(help="Message, receipt, -, domain or mailbox.")],
    file: Annotated[Path | None, typer.Argument(help="Optional .eml or JSON input.")] = None,
    evidence: _EvidenceOpt = None,
    dkim_key: _KeyOpt = None,
    offline: _OfflineOpt = False,
    inbox: _InboxOpt = None,
    fmt: FormatOpt = OutputFormat.RICH4,
    output: OutputOpt = None,
    output_dir: OutputDirOpt = None,
    compact: CompactOpt = False,
    deterministic: DeterministicOpt = False,
    min_severity: MinSeverityOpt = None,
    verbose: VerboseOpt = 0,
) -> None:
    """Check email domain policy, collect from a test inbox or inspect saved mail offline."""
    if file and evidence:
        _fail("supply only one input file", EXIT_USAGE)
    destination = _destination(fmt, output, output_dir)
    result, inputs = _import_input(
        target, file or evidence, destination, dkim_key, offline=offline, inbox=inbox
    )
    with _report_output(output_dir, output) as stream:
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
    if result.summary.failure_category:
        raise typer.Exit(EXIT_TARGET_FAILED)
