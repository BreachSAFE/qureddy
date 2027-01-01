# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Typer app assembly and the installed `qureddy` entry point.

Glue only — no command logic. The `scan tls`, `scan ssh`, `scan ike`, and `scan cert` command bodies
live in `scan.py`, `ssh.py`, `ike.py`, and `cert.py` and register themselves onto `scan_app` when
the package `__init__` imports them.
"""

from __future__ import annotations

import sys
import traceback
from typing import NoReturn

import click
import typer
from typer import _click as _typer_click  # the vendored Click fork Typer builds commands with
from typer.core import TyperGroup, TyperOption

from qureddy._branding import DESCRIPTION, PROJECT_NAME, PROJECT_URL, PROJECT_VERSION
from qureddy.cli._errors import (
    EXIT_INTERNAL_ERROR,
    EXIT_OK,
    EXIT_USAGE,
    _is_usage_error,
    _is_verbosity_dash_confusion,
    _is_version_misplacement,
)
from qureddy.cli._help import (
    _CERT_RUNTIME_GUIDE,
    _NO_WRAP_CONTEXT_SETTINGS,
    _SAMPLE_GUIDE,
    _SAMPLE_ROOT,
    _colorize_help_text,
)
from qureddy.cli._options import VersionOpt
from qureddy.core.logging import get_logger
from qureddy.core.score_policy import SCORE_METHODS
from qureddy.core.target_models import HOSTNAME_PATTERN, WEB_ORIGINS
from qureddy.scanners.common.process import install_signal_handlers, shutdown_signal

_LOG = get_logger(__name__)
_TRACEBACK_VERBOSITY = 3

# Issue #266: root `qureddy --help` previously said only "Commands: scan
# Run scans." — zero actionable guidance for a first-time user, who'd have
# to already know to drill into `scan` then `tls` then `--help` again to
# find the real EXAMPLES section. This gives root --help a taste of the
# real range (not just one example) and a direct pointer to the full
# reference. JSON and CBOM are repeated here even though they're also in
# `scan tls --help`'s EXAMPLES — deliberately not DRY: CBOM in particular
# is the product's own flagship differentiator ("Find what's
# quantum-vulnerable. Generate a CBOM. Move on." — the project's tagline),
# and a user who never drills past root --help shouldn't miss it.
_ROOT_EPILOG = _colorize_help_text(f"""\
QUICKSTART:

\b
# Human-readable TLS scan against the public product endpoint.
qureddy scan tls badssl.com:443

\b
# Scan a TLS endpoint with STARTTLS.
qureddy scan tls smtp.gmail.com:587 --starttls smtp

\b
# Scan an SSH endpoint.
qureddy scan ssh github.com

\b
# Replace vpn.example.org with an authorized IKE gateway. Requires ike-scan.
qureddy scan ike vpn.example.org --nat-t

\b
# Inspect a public Bitcoin account.
qureddy scan wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa

\b
# Inspect a public Litecoin account.
qureddy scan wallet Ler4HNAEfwYhBmGXcFP2Po1NpRUEiK8km2

\b
# Inspect a public Ethereum account.
qureddy scan wallet 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045

\b
# Inventory artifact files with the bundled Theia CBOM scanner.
qureddy scan dir {_SAMPLE_ROOT}/certs

\b
# Inventory a container image (Docker socket access is required in Docker).
qureddy scan image ghcr.io/example/application:latest

\b
# {_SAMPLE_GUIDE}
# {_CERT_RUNTIME_GUIDE}
qureddy scan cert {_SAMPLE_ROOT}/certs/ml_dsa_87.pem --format cbom

\b
# Inspect saved DNS responses and their reported DNSSEC status offline.
qureddy scan dns {_SAMPLE_ROOT}/dns/snapshot.json --format json

\b
# Check public email policy, or inspect a saved message or receipt offline.
qureddy scan email example.org
qureddy --email message.eml
qureddy scan email {_SAMPLE_ROOT}/email/delivery.json --offline --format rich4

\b
# Save a complete offline run. See scan email --help for PDF and HTML.
qureddy scan email {_SAMPLE_ROOT}/email/delivery.json --offline --output-dir ./run

\b
# Machine-readable output for CI pipelines.
qureddy scan tls pq.cloudflareresearch.com --format json

\b
# Generate a CBOM from the same scan.
qureddy scan tls pq.cloudflareresearch.com --format cbom

\b
# Tolerate transient network blips (3 retries).
qureddy scan tls tls-v1-2.badssl.com:1012 --retry-on tls_handshake_failed --retries 3

\b
# Verbose diagnostics (-v/-vv/-vvv or --v/--vv/--vvv).
qureddy scan tls tls-v1-2.badssl.com:1012 -v

MORE HELP:

\b
qureddy scan tls --help    # full options, examples, exit codes
qureddy scan ssh --help    # SSH options, examples, exit codes
qureddy scan ike --help    # IKE options, trust boundary, exit codes
qureddy scan wallet --help # wallet options, formats, trust boundary, exit codes
qureddy scan dir --help    # artifact directory CBOM options
qureddy scan image --help  # container image CBOM options
qureddy scan email --help  # policy, SMTP servers, messages and inboxes
qureddy --version          # show version

Project: {PROJECT_URL}
""")

# Issue #266: `qureddy scan --help` names the available scanner commands and
# explains why the CLI uses a scan command group.
_SCAN_EPILOG = _colorize_help_text(f"""\
qureddy scans TLS, SSH, IKE endpoints, offline certificate files, DNS records, messages and email receipts, public wallet targets, and artifact directories/images. "scan" is a command group so each
scanner has its own options, output formats, and exit-code behavior.

\b
qureddy scan tls <target>            # TLS endpoint (OpenSSL handshakes)
qureddy scan ssh <target>            # SSH endpoint (reads the KEXINIT offer)
qureddy scan ike <target>            # IKE endpoint (stock ike-scan adapter)
qureddy scan wallet <address>       # public Bitcoin, Litecoin, or Ethereum account
qureddy scan dir <path>              # artifact files in a directory (Theia CBOM)
qureddy scan image <name:tag>        # container-image artifacts (Theia CBOM)
qureddy scan cert <path>             # offline PEM/DER certificate evidence
qureddy scan email <domain>         # public policy or configured inbox/profile
qureddy scan email <host>:<port>    # verify one SMTP connection
qureddy scan email <file>           # .eml message or JSON receipt
qureddy scan dns <source>           # mail domain or saved DNS file
qureddy scan <domain>               # shortcut for scan email <domain>
qureddy scan https://example.org/   # email policy for this exact domain
qureddy scan tls --help              # full options, examples, exit codes
qureddy scan ssh --help              # SSH options and examples
qureddy scan ike --help              # IKE options and trust boundary
qureddy scan wallet --help           # wallet options and trust boundary
qureddy scan cert --help             # offline certificate options and trust boundary
qureddy scan email --help            # DNS policy, DKIM, SMTP and Postmaster reports
qureddy scan dns --help              # mail DNS, saved inputs and DNSSEC coverage

SCORING:

\b
Scoped grades when evidence permits  {", ".join(k for k, v in SCORE_METHODS.items() if v)}
Inventory without a numeric grade    {", ".join(k for k, v in SCORE_METHODS.items() if not v)}
Compare scores only within the same scope and method.
""")

# Issue #125: Typer's completion (`add_completion=True`) is what powers
# `qureddy --install-completion` plus tab completion of subcommands and
# `--format` values. Typer implements it by appending `--install-completion`
# and `--show-completion` to the ROOT command, which would clutter the
# hand-formatted help body (the reason completion was originally left off).
# Both can be had: this group keeps the two options fully functional while
# marking them hidden so they never render on `qureddy --help`. The
# completion options carry Typer's own eager callbacks, so hiding them from
# the help record does not affect their behavior.
_COMPLETION_OPTION_NAMES = frozenset({"install_completion", "show_completion"})


def _email_shortcut(value: str) -> bool:
    """Route domains and web origins to email while preserving explicit scanner names."""
    if value.startswith("-"):
        return False
    if value.lower().startswith(WEB_ORIGINS) or value.lower().endswith(".eml"):
        return True
    return "." in value and bool(HOSTNAME_PATTERN.fullmatch(value.removesuffix(".")))


class _RootGroup(TyperGroup):
    """Root command group that keeps completion options out of `--help`."""

    def parse_args(self, ctx: _typer_click.Context, args: list[str]) -> list[str]:
        """Delegate an explicit shortcut or bare mail domain to the email option parser."""
        bare_mail = args[:1] == ["scan"] and bool(args[1:]) and _email_shortcut(args[1])
        if args[:1] == ["--email"] or bare_mail:
            args = ["scan", "email", *args[1:]]
        return super().parse_args(ctx, args)

    def format_options(
        self, ctx: _typer_click.Context, formatter: _typer_click.HelpFormatter
    ) -> None:
        """Hide the completion options, then format Options/Commands as usual."""
        for param in self.get_params(ctx):
            if param.name in _COMPLETION_OPTION_NAMES and isinstance(param, TyperOption):
                param.hidden = True
        super().format_options(ctx, formatter)


app = typer.Typer(
    name="qureddy",
    cls=_RootGroup,
    help=f"{PROJECT_NAME} {PROJECT_VERSION} -- {DESCRIPTION}.",
    epilog=_ROOT_EPILOG,
    no_args_is_help=True,
    add_completion=True,
    # rich_markup_mode=None disables Typer's Rich-based formatter for help
    # output; falls back to Click's classic formatter which respects literal
    # newlines + the `\b` form-feed convention. Required for the multi-line
    # epilog blocks (EXAMPLES, EXIT CODES, ENVIRONMENT) to render one item
    # per line. See issue #71 for the full investigation.
    rich_markup_mode=None,
    context_settings=_NO_WRAP_CONTEXT_SETTINGS,
)
scan_app = typer.Typer(
    # Was "Run scans." — tautological for a scanning tool's one command
    # group, and the only line a user who doesn't read the epilog ever
    # sees on `qureddy --help`'s "Commands:" table. Now self-sufficient
    # without requiring the epilog below to explain what's being scanned.
    help="Inspect TLS, SSH, IKE, certificates, DNS records, email, wallets, directories and images.",
    epilog=_SCAN_EPILOG,
    no_args_is_help=True,
    rich_markup_mode=None,
    context_settings=_NO_WRAP_CONTEXT_SETTINGS,
)
app.add_typer(scan_app, name="scan")


def _configure_utf8_stdio() -> None:
    """Make the installed CLI's byte-stream contract UTF-8 on every OS.

    Windows otherwise inherits a locale-dependent encoding such as cp1252,
    which cannot represent all scan diagnostics and can turn a typed target
    failure into an internal encoding error.  In-process test and embedding
    streams may not expose ``reconfigure``; those already consume text and
    need no byte-level configuration.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="backslashreplace")


@app.callback(
    help=f"{PROJECT_NAME} {PROJECT_VERSION} -- {DESCRIPTION}.",
)
def _root(
    version: VersionOpt = None,
) -> None:
    """Root callback exists so `--version` can be wired at the app level.

    (Visible from `qureddy --version` without a subcommand.) The body
    is empty because `_version_callback` short-circuits via
    `is_eager=True`. Explicit `help=` above (not the docstring) is what
    Typer shows for `--help`/`help`, since an f-string can't populate
    `__doc__` — the docstring here is dev-facing only.
    """


@app.command("help", context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def show_help(ctx: typer.Context) -> None:
    """Show this message and exit.

    Issue #266 item 3: `qureddy help` (bare word, no dashes) is common
    muscle-memory (docker help, npm help) but previously errored with
    "No such command 'help'" — confirmed live by a user hitting this
    directly. `ctx.parent` is the root group's context since this
    command is registered on `app`; printing its help text and exiting
    0 makes `qureddy help` behave like `qureddy --help`, not an error.
    """
    if ctx.parent is not None:
        click.echo(ctx.parent.get_help())
    raise typer.Exit(code=EXIT_OK)


def _argv_verbosity() -> int:
    """Return the count-style verbosity requested on the raw command line.

    The top-level exception boundary runs outside Typer's callback context, so
    it cannot receive the parsed ``verbose`` value.  Re-reading only the
    count-style flags preserves the short and long verbosity aliases without
    introducing a second option parser or changing normal command dispatch.
    """
    count = 0
    for argument in sys.argv[1:]:
        if argument == "--verbose":
            count += 1
        elif argument.startswith("-") and not argument.startswith("--"):
            short_flags = argument[1:]
            if short_flags and set(short_flags) == {"v"}:
                count += len(short_flags)
    return count


def _normalize_verbosity_aliases() -> None:
    """Normalize double-dash verbosity aliases before Typer parses argv."""
    aliases = {"--v": "-v", "--vv": "-vv", "--vvv": "-vvv"}
    sys.argv[1:] = [aliases.get(argument, argument) for argument in sys.argv[1:]]


def _exit_with_error(exc: Exception) -> NoReturn:
    """Handle both Click hierarchies while distinguishing internal and usage failures."""
    if _is_usage_error(exc):
        if _is_version_misplacement(exc):
            sys.stderr.write(
                "qureddy: --version is a top-level flag. "
                "Try `qureddy --version` (without a subcommand).\n"
            )
            sys.exit(EXIT_USAGE)
        if _is_verbosity_dash_confusion(exc):
            sys.stderr.write(
                "qureddy: supported verbosity forms are -v/--v, -vv/--vv, "
                "-vvv/--vvv, or repeat --verbose.\n"
            )
            sys.exit(EXIT_USAGE)
        # ClickException.show() exists on both the real click hierarchy
        # and Typer's vendored fork (issue #186) — mypy can't verify
        # this across the two unrelated class hierarchies, same
        # reasoning as _is_usage_error's name-based MRO check.
        exc.show(file=sys.stderr)  # type: ignore[attr-defined]
        sys.exit(EXIT_USAGE)
    # Internal qureddy bugs route to EX_SOFTWARE (70), not exit 2.
    # CI scripts branching on `$? == 2` must be able to trust that
    # 2 means "target scan failed", not "qureddy itself crashed".
    _LOG.exception(
        "cli.internal_error",
        error_type=type(exc).__name__,
        exc_info=True,
    )
    sys.stderr.write(f"qureddy: unexpected error: {exc}\n")
    if _argv_verbosity() >= _TRACEBACK_VERBOSITY:
        traceback.print_exception(exc, file=sys.stderr)
    sys.exit(EXIT_INTERNAL_ERROR)


def main() -> None:
    """Entry point that maps Click usage errors to project exit code 4.

    Typer/Click default to exit code 2 for invalid options (e.g. an
    unknown `--format` value or a malformed `--retries` integer). The
    project's documented exit-code surface uses 2 for *target scan
    failure*, so usage errors must surface as 4. This wrapper detects
    usage errors by shape (`_is_usage_error`, issue #186) and re-exits
    with 4.

    Special case: `--version` on a subcommand fires a Click "No such
    option" error because the flag is registered at the root callback
    only (matches git/docker/gh convention). Default Click error
    suggests `--verbose` which is wrong — replace with a hint at the
    root-level form.
    """
    _configure_utf8_stdio()
    install_signal_handlers()
    _normalize_verbosity_aliases()
    try:
        exit_code = app(standalone_mode=False)
    except click.exceptions.Exit as exc:
        sys.exit(exc.exit_code)
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 -- dispatch by shape (_is_usage_error), not isinstance
        _exit_with_error(exc)
    signum = shutdown_signal()
    if signum is not None:
        sys.exit(128 + signum)
    sys.exit(EXIT_OK if exit_code is None else exit_code)
