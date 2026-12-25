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
from qureddy.scanners.email.report import import_email, scan_email_live

_EvidenceOpt = Annotated[
    Path | None, typer.Option("--evidence", help="Supply the input file or - instead of FILE.")
]
_KeyOpt = Annotated[
    Path | None, typer.Option("--dkim-key", help="Saved RSA DKIM TXT response (.txt or .wire).")
]
_LiveOpt = Annotated[
    bool, typer.Option("--live", help="Perform live DNS lookups for the domain (no evidence file).")
]

_EMAIL_EPILOG = _colorize_help_text(f"""\
QUICK START:

\b
# Analyze a saved email message (.eml file).
qureddy scan email message.eml

\b
# Analyze offline evidence from your MTA/delivery system.
qureddy scan email example.com --evidence delivery.json --format json

\b
# Export findings to CycloneDX CBOM for compliance workflows.
qureddy scan email example.com --evidence delivery.json --format cbom -o report.cdx.json

EXAMPLES:

\b
# 1. LIVE MESSAGE ANALYSIS
# Parse a raw .eml file and validate DKIM signatures.
qureddy scan email message.eml
qureddy scan email message.eml --dkim-key saved-pubkey.txt

\b
# Read from stdin with an expected From domain.
qureddy scan email sender@example.org < message.eml
qureddy scan email - < message.eml

\b
# 2. OFFLINE EVIDENCE ANALYSIS (MTA/Gateway integration)
# Analyze pre-recorded DKIM, SMTP and TLS evidence from your mail system.
qureddy scan email example.com --evidence /path/to/delivery.json
qureddy scan email example.com --evidence delivery.json --format json -vvv

\b
# 3. EXPORT FORMATS
# CycloneDX CBOM for SBOM/compliance tools.
qureddy scan email example.org --evidence mail.json --format cbom -o mail.cdx.json

\b
# SARIF for GitHub/GitLab security dashboards.
qureddy scan email example.org --evidence mail.json --format sarif -o mail.sarif.json

\b
# CSV for Prisma Cloud, spreadsheets, or bulk import.
qureddy scan email example.org --evidence mail.json --format csv -o mail.csv

\b
# Nuclei JSONL for DefectDojo or vulnerability management.
qureddy scan email example.org --evidence mail.json --format nuclei -o mail.jsonl

\b
# 4. BUNDLE OUTPUT (all formats at once, same scan ID)
qureddy scan email example.org --evidence mail.json --output-dir ./reports

\b
# 5. VERBOSE/DEBUG
qureddy scan email example.com --evidence mail.json -vvv

{_OUTPUT_HELP_SECTION}

WHAT THIS SCANNER CHECKS:

\b
DKIM (RFC 6376, RFC 8301, RFC 8463):
  - Signature verification status (pass/fail/missing)
  - Key algorithm strength (RSA-2048+, Ed25519)
  - Quantum readiness (Ed25519 is PQ-ready, RSA is not)
  - Selector and signing domain alignment
  - Signed header coverage (From, To, Subject, Date, etc.)
  - Signature expiration and body hash integrity

\b
DMARC (RFC 7489):
  - Policy strength (none, quarantine, reject)
  - DKIM alignment mode (strict/relaxed)
  - SPF alignment mode (strict/relaxed)
  - Aggregate report (rua) and forensic report (ruf) endpoints

\b
SPF (RFC 7208):
  - Record presence and syntax
  - Policy strictness (-all, ~all, ?all)

\b
MTA-STS (RFC 8461) & TLS-RPT (RFC 8460):
  - TLS enforcement policy
  - Report delivery endpoints (mailto/https)

\b
TRANSPORT SECURITY:
  - TLS version negotiated (TLSv1.2, TLSv1.3)
  - Cipher suite strength
  - Key exchange algorithm (ECDHE, X25519, ML-KEM)
  - Quantum readiness of the transport session

EVIDENCE JSON STRUCTURE:

The --evidence file accepts JSON from your MTA, gateway, or delivery system.
Minimal structure for DKIM analysis:

\b
{{
  "local": {{
    "author_domain": "example.com",
    "dkim": [
      {{
        "verified": true,
        "domain": "example.com",
        "selector": "s1",
        "signature_algorithm": "rsa-sha256",
        "public_key": {{
          "algorithm": "RSA",
          "bits": 2048
        }}
      }}
    ]
  }}
}}

\b
Full evidence structure supports:
  local.dkim[]              DKIM signature results (list of 1-32)
  local.transport           TLS session details (tls, cipher, group)
  local.policy              DMARC/SPF policy records
  local.contacts            Report endpoints (dmarc_reports, tls_reports)
  local.author_domain       The From: header domain
  local.message_sha256      Message body hash (for unsigned mail, use with [])
  postmaster                Google Postmaster Tools data (optional)

\b
DKIM signature fields:
  verified                  true/false - signature verification result
  reason                    "bad_signature", "key_not_found", etc. (if failed)
  domain                    Signing domain (d= tag)
  selector                  DKIM selector (s= tag)
  from_domain               From: header domain
  from_domain_match         true if d= aligns with From:
  signature_algorithm       "rsa-sha256", "ed25519-sha256"
  signed_headers            ["from", "to", "subject", "date", ...]
  public_key.algorithm      "RSA" or "Ed25519"
  public_key.bits           Key size (2048, 4096, etc.)

\b
Transport fields:
  tls                       "TLSv1.2", "TLSv1.3"
  cipher                    "TLS_AES_256_GCM_SHA384", etc.
  group                     "X25519", "X25519MLKEM768" (hybrid PQ)
  outcome                   "encrypted", "plaintext", "starttls_failed"

QUANTUM READINESS:

Email scanner assesses post-quantum cryptographic readiness:

\b
  DKIM Signatures:
    Ed25519-SHA256    Quantum-ready (recommended)
    RSA-SHA256        Not quantum-ready (harvest-now-decrypt-later risk)

\b
  TLS Transport:
    X25519MLKEM768    Quantum-ready hybrid key exchange
    X25519            Classical (not quantum-ready)
    ECDHE             Classical (not quantum-ready)

\b
  Findings report quantum readiness status for each signature and session.

SEVERITY LEVELS:

\b
  CRITICAL   DKIM signature failed + DMARC reject policy
  HIGH       DKIM signature failed, missing DMARC, weak keys
  MEDIUM     Relaxed DMARC alignment, missing TLS-RPT
  LOW        Informational findings, best practice recommendations
  INFO       Positive findings (signature passed, strong policy)

EXIT CODES:

\b
0   Report written
3   Required report converter unavailable (breachsafe-pdf for PDF/HTML)
4   Invalid domain, input, options or output path
70  Rendering or output commit failed (internal error)

COVERAGE NOTES:

\b
  - Reads .eml messages or JSON evidence up to 4 MiB
  - Trusts saved verifier results (makes no DNS/SMTP/Google requests)
  - Use - for piped messages; bare domains bind stdin
  - A single delivery cannot establish a domain QuScore
  - PDF/HTML require breachsafe-pdf; email PDF also requires Poppler pdftotext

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


def _import_input(
    target: str, source: Path | None, destination: Path | None, key: Path | None, *, live: bool = False
) -> tuple[ScanResult, tuple[os.stat_result, ...]]:
    """Keep untrusted mail and local parts out of every failure diagnostic."""
    try:
        # Check for explicit live DNS mode via --live flag
        if live:
            return scan_email_live(target), ()

        domain, path = resolve_input(target, source)
        identities = _input_identities(path, key)
        if destination:
            protect_inputs(destination, identities)
        return import_email(domain, path or sys.stdin.buffer, key_file=key), identities
    except TargetParseError as exc:
        _fail(str(exc), EXIT_USAGE)
    except OSError:
        _fail("cannot read email input or resolve output path", EXIT_USAGE)
    except ValueError:
        _fail("invalid mail domain or email receipt", EXIT_USAGE)


@scan_app.command("email", epilog=_EMAIL_EPILOG, context_settings=_NO_WRAP_CONTEXT_SETTINGS)
def scan_email_cmd(
    target: Annotated[str, typer.Argument(help="Message, receipt, -, domain or mailbox.")],
    file: Annotated[Path | None, typer.Argument(help="Optional .eml or JSON input.")] = None,
    evidence: _EvidenceOpt = None,
    dkim_key: _KeyOpt = None,
    live: _LiveOpt = False,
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
    if live and (file or evidence):
        _fail("--live cannot be combined with evidence files", EXIT_USAGE)
    if live and dkim_key:
        _fail("--dkim-key requires a message, not a live domain scan", EXIT_USAGE)
    destination = _destination(fmt, output, output_dir)
    result, inputs = _import_input(target, file or evidence, destination, dkim_key, live=live)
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
