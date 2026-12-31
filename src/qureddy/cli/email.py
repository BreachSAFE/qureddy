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
from pathlib import Path
from typing import Annotated

import typer

from qureddy.cli._email_help import EMAIL_EPILOG
from qureddy.cli._errors import EXIT_TARGET_FAILED, EXIT_USAGE, _fail
from qureddy.cli._help import _NO_WRAP_CONTEXT_SETTINGS
from qureddy.cli._options import (
    CompactOpt,
    DeterministicOpt,
    FormatOpt,
    MinSeverityOpt,
    OutputDirOpt,
    OutputOpt,
    ThemeOpt,
    VerboseOpt,
    configure_output_logging,
    select_output,
)
from qureddy.cli._render import protect_inputs, run_report
from qureddy.cli.main import scan_app
from qureddy.core.errors import TargetParseError
from qureddy.core.models import OutputFormat, ScanResult
from qureddy.scanners.email.detect import INPUT_HINT, resolve_input, smtp_target
from qureddy.scanners.email.profile import EmailProfile
from qureddy.scanners.email.report import (
    check_inbox,
    check_publisher,
    check_submission,
    import_email,
)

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


def _validate_smtp_inputs(
    source: Path | None, key: Path | None, inbox: str | None, *, offline: bool
) -> None:
    """Reject competing sources before opening any SMTP connection."""
    if offline or key or inbox is not None or source or _has_redirected_input():
        _fail("SMTP requires a server alone, without offline or message inputs", EXIT_USAGE)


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
        if endpoint := smtp_target(target):
            _validate_smtp_inputs(source, key, inbox, offline=offline)
            return check_submission(endpoint), ()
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


@scan_app.command("email", epilog=EMAIL_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_email_cmd(
    target: Annotated[
        str, typer.Argument(help="Message, receipt, -, domain, mailbox or SMTP HOST:PORT.")
    ],
    file: Annotated[Path | None, typer.Argument(help="Optional .eml or JSON input.")] = None,
    evidence: _EvidenceOpt = None,
    dkim_key: _KeyOpt = None,
    offline: _OfflineOpt = False,
    inbox: _InboxOpt = None,
    formats: FormatOpt = None,
    theme: ThemeOpt = "white",
    output: OutputOpt = None,
    output_dir: OutputDirOpt = None,
    compact: CompactOpt = False,
    deterministic: DeterministicOpt = False,
    min_severity: MinSeverityOpt = None,
    verbose: VerboseOpt = 0,
) -> None:
    """Check mail policy, verify an SMTP connection, collect from an inbox or inspect saved mail."""
    fmt, output = select_output(
        formats, output, output_dir, default=OutputFormat.RICH4, theme=theme
    )
    configure_output_logging(output_dir, fmt, verbose, quiet=False, json_logs=False)
    if file and evidence:
        _fail("supply only one input file", EXIT_USAGE)

    def collect(destination: Path | None) -> tuple[ScanResult, tuple[os.stat_result, ...]]:
        return _import_input(
            target, file or evidence, destination, dkim_key, offline=offline, inbox=inbox
        )

    run_report(
        collect,
        fmt,
        verbose,
        output=output,
        output_dir=output_dir,
        theme=theme,
        compact=compact,
        min_severity=min_severity,
        deterministic=deterministic,
    )
