# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
"""Email examples and options → Click no-wrap text → scan email help."""

from __future__ import annotations

from qureddy._branding import PROJECT_URL
from qureddy.cli._help import (
    _IN_IMAGE,
    _OUTPUT_HELP_SECTION,
    _SAMPLE_GUIDE,
    _SAMPLE_REPORTS,
    _SAMPLE_ROOT,
    _colorize_help_text,
)

_INPUTS = """\
INPUT TYPES:

\b
Domain    gmail.com             Read published DNS policy.
Web host  https://gmail.com/    Check the exact domain without visiting the URL.
Mailbox   sender@example.org    Use the domain only. No mailbox login.
Server    HOST:PORT             Implicit TLS on 465, required STARTTLS elsewhere.
STARTTLS  smtp://HOST[:PORT]    Require STARTTLS. Default port 587.
TLS       smtps://HOST[:PORT]   Start TLS immediately. Default port 465.
Message   ./email.eml           Read an original message from disk.
Stdin     -                     Read one original message from a pipe.
Receipt   ./delivery.json       Import saved evidence and verifier results.
MailHog   --inbox URL           Read one matching original via the API.
IMAPS     --inbox imaps://HOST  Read one matching original over verified TLS.

HTTP(S) inputs accept only a domain and an optional trailing slash. Supply
a bare domain to bind an offline file. No parent domain is inferred.
Use the sender's domain for policy. A server name is checked exactly as
entered. A domain alone cannot verify DKIM or establish an SMTP session.
For a message, QuReddy uses the From domain even if another domain signed it.
Supply DOMAIN FILE or DOMAIN --evidence FILE to require a matching domain.
Use ./NAME for a filename resembling a domain or mailbox.

For one SMTP connection, use a hostname, IPv4 address or bracketed IPv6
address. QuReddy verifies the certificate and server identity. It never
falls back to plaintext, logs in or sends mail. It stores no messages or
credentials. It skips MX discovery, other ports, policy and DKIM checks.
Use a server without a file, pipe, --evidence, --inbox, --offline or --dkim-key.

Files and pipes stay local. Stdin accepts messages only. A pipe takes
precedence over configured sources. For a bare domain, QuReddy selects a
configured profile first, then a configured inbox, then public policy.
A missing configured profile is an error. Use --offline with explicit input
to ignore both settings and disable all network access."""

_REPORT_TOOLS = (
    "Report tools are included. Mount a writable directory to keep the files."
    if _IN_IMAGE
    else "Run 'just report-tools' in the checkout. Email PDF needs WeasyPrint and pdftotext."
)
_EXAMPLES = f"""\
EXAMPLES:

\b
# Domain policy and verbose findings. Rich4 is the default.
qureddy scan email gmail.com
qureddy scan email gmail.com --format rich4 --vvv
qureddy scan gmail.com
qureddy scan email gmail.com --min-severity high
qureddy scan email gmail.com --min-severity critical

\b
# Check one SMTP connection. Replace the example host with your server.
qureddy scan email smtp.example.org:587 --output-dir ./smtp-run
qureddy scan email smtp://smtp.example.org
qureddy scan email smtps://smtp.example.org

\b
# Original mail, saved key, expected author and stdin.
qureddy scan email ./email.eml --offline
qureddy --email ./email.eml --offline --dkim-key ./dkim.txt
qureddy scan email example.org ./email.eml
qureddy scan email - < email.eml
cat email.eml | qureddy scan email example.org -

\b
# {_SAMPLE_GUIDE}
mail={_SAMPLE_ROOT}/email
qureddy scan email "$mail/delivery.eml" --offline --dkim-key "$mail/delivery-key.txt"
qureddy scan email "$mail/delivery.json" --offline --format json
QUREDDY_EMAIL_DIR="$mail/profiles" qureddy scan email qureddy.test
QUREDDY_EMAIL_DIR="$mail/profiles" qureddy scan email sender.test
qureddy scan email "$mail/profiles/exchange.test.json" --offline

\b
# Read two forwarding seals offline. No key means verification stays unchecked.
qureddy scan email "$mail/arc.eml" --offline --format rich4 --vvv

\b
# Save a full bundle, one file or selected formats from one scan.
# Compare with {_SAMPLE_REPORTS}. Reports are outputs, not input receipts.
qureddy scan email "$mail/delivery.json" --offline --output-dir ./mail-run
qureddy scan email "$mail/delivery.json" --offline --format cbom -o mail.cdx.json
qureddy scan email "$mail/delivery.json" --offline --format csv --format sarif -o ./exports

\b
# {_REPORT_TOOLS}
mail={_SAMPLE_ROOT}/email
qureddy scan email "$mail/delivery.json" --offline --format html -o mail.html
qureddy scan email "$mail/delivery.json" --offline --format pdf -o mail.pdf
qureddy scan email "$mail/delivery.json" --offline --format html --format pdf

\b
# Use a dedicated inbox. Replace the example sender domain with your own.
qureddy scan email qureddy.test --inbox http://127.0.0.1:8025 --vvv
export QUREDDY_EMAIL_USER=audit@example.org
qureddy scan email example.org --inbox imaps://mail.example.org:993 --vvv

\b
# Save selected files or add exports to a complete bundle.
qureddy scan email gmail.com --format json --format cbom --format csv -o ./reports
qureddy scan email gmail.com --format html --format pdf --output-dir ./gmail-results
qureddy scan email ./delivery.json --format ocsf --format nuclei -o ./imports"""

_FEATURES = """\
FEATURES DETECTED:

\b
SPF       Parse v=spf1 and the fallback policy. No sender IP test.
DMARC     Inspect policy, inheritance, rua aggregate and ruf failure reports.
MTA-STS   Check the TXT indicator and fetch the published policy via verified
          HTTPS when an MX route applies. Files use saved policy only.
TLS-RPT   Validate mailto: and HTTPS destinations. No test reports are sent.
BIMI      Inspect default._bimi and supported static SVG Tiny PS features.
DKIM      Check RSA-SHA256 and Ed25519-SHA256 with matching public keys.
          Flag prohibited RSA-SHA1 and short RSA keys separately.
ARC       Check structure, the latest message signature and all seals
          when the required RSA-SHA256 keys are available.
S/MIME    Identify signed or encrypted MIME declarations and legacy digests.
OpenPGP   Identify signed or encrypted MIME declarations and legacy digests.
SMTP      Verify one live connection or review saved transport evidence.
DANE      Read MX and SMTP TLSA records for up to eight live delivery routes.
DNSSEC    Docker includes Unbound for public recursion. Set QUREDDY_DNS_MODE=forward
          for internal DNS. Native installs use Unbound with system DNS servers
          when installed. Check Validating resolver in coverage.
Providers Import saved Google Postmaster v2 and Exchange observations.

For ordinary domains, dns-validator.json selects a trusted DNS-over-TLS
resolver on 127.0.0.1 for policy, hosted mail routes and DKIM/ARC keys.
Errors never fall back to system DNS. See qureddy scan dns --help for setup.
For .test zones, use test-dns.json with a DNSKEY pin or validator_name.

A live domain or inbox check may fetch an MTA-STS policy and a BIMI logo
over HTTPS. It does not connect to SMTP. Ordinary DNS answers alone cannot
verify DANE. For .test domains, sts_port selects a local policy service.
MIME metadata cannot establish signature validity or successful decryption.

Files and pipes require a matching saved key to verify DKIM. Use --dkim-key
with a DNS TXT response in text or wire format. An explicit key matching no
supported signature exits 4. A failed verification appears in the report.
Ed25519 verification uses OpenSSL 3.5. A saved key cannot prove DNS trust."""

_INBOX = """\
INBOX AND PROFILES:

\b
QUREDDY_EMAIL_DIR    Local DOMAIN.json or DOMAIN.eml and optional keys/
QUREDDY_EMAIL_INBOX  Default MailHog or IMAPS endpoint for a bare domain
QUREDDY_EMAIL_USER   IMAPS login for a dedicated account

For alice@company.test, use company.test as the domain. The inbox is
where you received the message. It can belong to a different provider.
Exchange Online requires OAuth, which this IMAPS client does not support.

An explicit --inbox selects a live inbox. Use it with a domain and without
files, pipes, --offline or --dkim-key. IMAPS prompts in a terminal for an app
password after TLS validation. Keep credentials out of URLs. MailHog accepts
HTTPS or HTTP on 127.0.0.1 with an explicit port. Use the API port, not SMTP.

QuReddy selects the newest usable original from up to 20 candidates.
MailHog also requires a matching envelope domain and limits its response to
8 MiB. No mail is sent. The inbox supplies the message. DNS supplies policy
and signing keys for observed selectors. Inbox TLS describes this connection
only.

Use up to 4 MiB per input, 256 KiB of message headers and 32 DKIM signatures.
Profile keys use keys/SELECTOR._domainkey.SIGNER.txt or .wire. Import only
trusted JSON receipts. For batch data and Postmaster examples see
docs/reference/email-profiles.md."""

_SCORES = """\
QUSCORE:

\b
policy     Published controls, separate from any individual delivery.
message    Signing algorithm, DKIM verdict and signed content coverage.
transport  One verified SMTP connection or a recorded SMTP hop.
delivery   Message and recorded SMTP negotiation for the same delivery.
provider   Receiver results or saved Postmaster measurements.

Read the scope with the grade. A declaration alone can earn provisional
points. An insufficient result means no numeric grade could be justified.
For a live server, missing required STARTTLS or failed peer verification
is adverse. An unreachable server is insufficient. Both exit 2 without a
grade. If the peer passes but the issuer signature is unreported, check
SMTP peer certificate coverage for a local OpenSSL problem.

TXT controls alone can earn up to 625 (300 base plus 325 policy points).
Unresolved policy checks leave a provisional subtotal without a letter.
The limitation shows the possible range. SMTP and signatures are separate.
Read policy_gaps and the corresponding finding's evidence_ids in JSON.
The grade does not measure provider security or end-to-end encryption.
Branding earns no points. A policy grade cannot prove TLS or quantum readiness.
Use --format json for summary.quscore, a separate summary.policy_score when
available, per-delivery scores, evidence and collection coverage."""

_EXPORTS = f"""\
{_OUTPUT_HELP_SECTION}

\b
rich4 / rich   Terminal report. Use rich4 to skip the alias warning.
json / jsonl   Full scan or findings followed by a summary.
cbom / csv     CycloneDX 1.7 inventory or 140-column Prisma CSV.
nuclei / ocsf  DefectDojo Nuclei events or OCSF events in JSON Lines.
sarif          SARIF results for code review.
markdown       Portable report for reviews and tickets.
html / pdf     Executive reports from the same CBOM.

Repeated formats produce one file per view. Rich and Rich4 share
scan.rich.txt. SMTP endpoint reports include the host, port and UTC
scan time. Other email reports use report.html and report.pdf.

The full bundle includes JSON, CBOM, JSONL, CSV, Rich, two Markdown views
and manifest.json. Add --format for HTML, PDF, SARIF, Nuclei or OCSF.
Do not combine --output-dir with -o. A failed conversion leaves the
previous bundle intact.

HTML and PDF show up to three findings and label a separate
DNS policy grade when available. Use JSON for all findings and factors.

EXIT CODES:

\b
0   Report written. Review findings even when the command succeeds.
2   SMTP or TLS failed, inbox collection failed or policy DNS unavailable.
3   Required report converter unavailable.
4   Invalid target, input, options or output path.
70  Rendering or output commit failed.

Project: {PROJECT_URL}"""

EMAIL_EPILOG = _colorize_help_text(
    "\n\n".join((_INPUTS, _EXAMPLES, _FEATURES, _INBOX, _SCORES, _EXPORTS))
)
