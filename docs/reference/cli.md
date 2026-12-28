# CLI reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

This page records the installed `qureddy` command surface. Option names,
defaults, accepted values, exit codes, and environment variables match the
installed help output.

## Contents

1. [Root command](#1-root-command)
2. [`qureddy scan`](#2-qureddy-scan)
3. [`qureddy scan ssh`](#3-qureddy-scan-ssh)
4. [`qureddy scan tls`](#4-qureddy-scan-tls)
5. [`qureddy scan ike`](#5-qureddy-scan-ike)
6. [`qureddy scan wallet`](#6-qureddy-scan-wallet)
7. [`qureddy scan dir`](#7-qureddy-scan-dir)
8. [`qureddy scan image`](#8-qureddy-scan-image)
9. [Target syntax](#9-target-syntax)
10. [Output formats](#10-output-formats)
11. [Output streams](#11-output-streams)
12. [Exit codes](#12-exit-codes)
13. [Environment variables](#13-environment-variables)
14. [Related documentation](#14-related-documentation)

## 1. Root command

```text
qureddy [OPTIONS] COMMAND [ARGS]...
```

| Option | Meaning |
| --- | --- |
| `-V`, `--version` | Print the version line and exit |
| `-h`, `--help` | Print root help and exit |

| Command | Meaning |
| --- | --- |
| `help` | Print root help and exit |
| `scan` | Select TLS, SSH, IKE, certificate, DNS, email, wallet, directory or image scanning |
| `capabilities` | Report target-free local QuReddy and OpenSSL capabilities |

The version line is:

```text
BreachSAFE QuReddy <version> -- https://github.com/breachsafe/qureddy
```

### `qureddy capabilities`

```text
qureddy capabilities [OPTIONS]
```

The command performs local executable inspection only. It does not resolve a
hostname or contact a scan target. The selected OpenSSL executable supplies
the version banner, TLS 1.3 key-exchange groups, and TLS signature schemes
using `list -tls1_3 -tls-groups` and `list -tls-signature-algorithms`.
These are local capabilities. A peer may support a different set.

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--format` | `text` or `json` | `text` | Select an operator or machine-readable response |
| `--openssl` | path | automatic | Select the local OpenSSL 3.5.x LTS executable (minimum 3.5.8) |
| `--timeout` | integer `1..300` | `30` | Timeout for each local capability command |
| `-h`, `--help` | flag | n/a | Print capability help and exit |

The JSON response uses schema `qureddy.capabilities.v1`:

```json
{
  "schema_version": "qureddy.capabilities.v1",
  "target_free": true,
  "status": "ready",
  "qureddy": {"name": "BreachSAFE QuReddy", "version": "<version>", "source_url": "<url>"},
  "openssl": {
    "name": "openssl",
    "path": "<selected executable>",
    "version": "<reported version>",
    "supports_tls13_groups": true,
    "supports_x25519mlkem768": true,
    "failure_category": null
  },
  "scanner": {
    "kex_groups": ["X25519MLKEM768", "x25519"],
    "signature_algorithms": ["ed25519", "mldsa65"]
  }
}
```

When local inspection fails, `status` is `failed`, `openssl.failure_category`
identifies the typed local failure, and both `scanner` inventories are `null`.
The two OpenSSL support flags are absent when group inspection did not run.
Only a completed group check can report `true` or `false`.

Examples:

```bash
qureddy capabilities
qureddy capabilities --format json
qureddy capabilities --openssl /absolute/path/to/openssl --format json
```

## 2. `qureddy scan`

```text
qureddy scan [OPTIONS] COMMAND [ARGS]...
```

| Option | Meaning |
| --- | --- |
| `-h`, `--help` | Print scan group help and exit |

| Command | Meaning |
| --- | --- |
| `tls` | Scan a TLS endpoint |
| `ssh` | Scan an SSH or SFTP endpoint |
| `ike` | Scan an IKE endpoint through stock `ike-scan` |
| `cert` | Inspect a PEM or DER file or directory offline. [One certificate grade](../quscore.md#13-offline-certificates) covers the subject, issuer, usage and dates. Directories and bundles remain inventories. |
| `dns` | [Inspect a mail domain](#mail-domain-dns), [use local DNS](#local-mail-dns) or [read a saved snapshot](#saved-dns-snapshots) |
| `email` | Check published policy or [one SMTP connection](#smtp-server-targets), collect an original from an inbox or inspect saved mail |
| `wallet` | Scan a public Bitcoin, Litecoin, or Ethereum account |
| `dir` | Scan artifact files in a directory with `cbomkit-theia` |
| `image` | Scan a container image with `cbomkit-theia` |

The Docker image includes Theia. Native installations need a separate
`cbomkit-theia` executable for `scan dir` and `scan image`.

### Mail domain DNS

Use the domain after `@` in the email address. Replace `example.org` with
your domain. Run from a directory without a file of that name.

```sh
qureddy scan dns example.org --format rich4 -vvv
qureddy scan email example.org --format rich4 -vvv
```

A bare domain and its HTTP(S) origin select the same subject. For example,
`qureddy scan email https://example.org/` and `qureddy scan example.org`
check `example.org`. Only a single trailing slash is optional. Keep ports,
credentials, paths, queries and fragments out of the URL. The input URL is
never fetched. Use a bare domain to bind a saved message to its author.

`scan dns DOMAIN` requests TXT at the domain, `_dmarc`, `_mta-sts` and
`_smtp._tls`. It also requests CAA and MX at the domain and SMTP TLSA for
up to eight mail exchangers, including third-party hosts. It does not open
an SMTP session. An HTTP(S) URL with just a hostname selects that exact domain.

Inspect `evidence[].dns` for each question and `summary.quscore.factors`
for the corresponding units and evidence IDs. The [DNS policy grade](../architecture/dns-evidence.md#standalone-dns-scoring-budget)
requires all seven decisions. A failed lookup leaves a gap. A confirmed
missing policy earns zero for that control. `--output-dir` saves the
assessment and the observations together.

```sh
qureddy scan dns qureddy.test --output-dir dns-reports -vvv
jq '.summary.quscore | {method, publication, coverage, units, gaps, score, rating, readiness_scope}' dns-reports/scan.json
```

Use a [configured lab zone](#local-mail-dns) for this example.

Give `scan dns` the mail domain. A recursive resolver address such as
`1.1.1.1` or `8.8.8.8` is invalid as the scan target. To compare providers,
change the upstream forwarder in your local validating resolver and keep
the target domain the same.

Both commands default to the system resolver, which leaves `dnssec` indeterminate.
For DNS over TLS, [configure a trusted validator](email-profiles.md#use-a-trusted-dns-validator).
Look for `loopback-validating-resolver` in `source`. QuReddy never retries a
failed lookup through system DNS.

With no local or inbox source selected, `scan email DOMAIN` and `scan DOMAIN`
add SPF, DMARC, MTA-STS, TLS-RPT and BIMI checks and a policy assessment.
A valid MTA-STS indicator and applicable mail route trigger a request to
`https://mta-sts.<domain>/.well-known/mta-sts.txt` on port 443. QuReddy
verifies the HTTPS server certificate and rejects redirects. It may also
fetch an advertised BIMI logo. [Configured test zones](#local-mail-dns)
use loopback services only. A domain check opens no SMTP connection and
cannot verify a message signature.

To compare live DNS and email evidence in a source checkout, use an
ordinary mail domain with one to eight MX hosts. The check uses the configured
validator when present and the system resolver otherwise. It compares the
domain and HTTPS inputs, DNSSEC verdicts, mail routes and DANE evidence
links. The email score and assessment status print in the terminal.
It uses live publications and removes temporary reports on exit.

```sh
uv run --locked bash scripts/check-live-mail-domain.sh "$MAIL_DOMAIN"
```

Run `qureddy scan email --help` for the complete input and output guide.
A pipe selects the message on stdin. Otherwise a configured directory takes
precedence over a configured inbox. Use `--offline` with an explicit source
to bypass both. An explicit `--inbox` requires a domain without a file,
pipe, `--dkim-key` or `--offline`. See [email profiles](email-profiles.md)
for dedicated inbox setup, saved keys and the limits of each check.

```sh
qureddy scan email qureddy.test --inbox http://127.0.0.1:8025
qureddy scan email tests/fixtures/email/delivery.eml --offline
```

### SMTP server targets

Give `qureddy scan email` one server and port, or use an SMTP URL.
A bare hostname still selects the [domain check](#mail-domain-dns).

| Target | TLS mode | Port |
| --- | --- | --- |
| `HOST:PORT` | Implicit TLS on 465, mandatory STARTTLS on every other port | Required |
| `smtp://HOST[:PORT]` | Mandatory STARTTLS | Defaults to 587 |
| `smtps://HOST[:PORT]` | Implicit TLS | Defaults to 465 |

Use a hostname, an IPv4 address or a bracketed IPv6 address. The URL
scheme selects the TLS mode even when you specify a different port.
Replace the example host or address with your server.

```sh
qureddy scan email smtp.example.org:587
qureddy scan email smtp://smtp.example.org
qureddy scan email smtps://smtp.example.org
qureddy scan email '[2001:db8::25]:465'
```

QuReddy verifies the certificate chain and checks the supplied hostname
or IP address against the certificate. It never falls back to plaintext.
The client never logs in or sends mail. It stores no messages or credentials.
It connects only to the specified server and port, without looking up MX
records or trying other servers or ports.

A successful check produces a transport QuScore for that connection only.
Domain policy, message delivery and DKIM signatures remain unassessed.

| Live SMTP outcome | Exit | What to look for in `scan.json` |
| --- | --- | --- |
| Verified connection | `0` | `summary.quscore.peer_validation` is `pass`. Check `SMTP peer certificate` in `coverage` for leaf inventory. |
| Required STARTTLS absent from EHLO | `2` | `adverse`, `starttls_unavailable`. QuReddy stopped before sending any mail. |
| Certificate trust or server identity failed | `2` | `adverse`, peer validation `fail` |
| Connection failed or the advertised upgrade was rejected | `2` | `insufficient`. Check `summary.failure_category` for the cause. |

Both `adverse` and `insufficient` leave the live score and rating null.
An unavailable local OpenSSL parser can leave the issuer signature
`unreported` even after peer verification succeeds. See the
[live SMTP walkthrough](../how-to/scan/masterclass/email-security.md#check-a-live-smtp-connection).

Invalid targets exit `4`. The command also exits `4` if you combine a server with an input
file, a pipe, `--evidence`, `--inbox`, `--offline` or `--dkim-key`.

### Saved email evidence

Run from the repository root. `qureddy --email` and `qureddy scan email` share one
command. It infers the author from From, even when a third party signed the mail.
For provider-only exports, it uses the Postmaster domain.

```sh
mail=tests/fixtures/email
qureddy --email "$mail/delivery.eml" --dkim-key "$mail/delivery-key.txt" -vvv
qureddy scan email "$mail/delivery.eml"
qureddy --email qureddy.test "$mail/delivery.eml"
qureddy --email sender@qureddy.test < "$mail/delivery.eml"
qureddy scan email - < "$mail/delivery.eml"
sh scripts/check-email.sh --message
```

Use `DOMAIN FILE` or `DOMAIN --evidence FILE` to check the author or receipt
domain. A mailbox checks only its domain. Use `./NAME` to select a filename
that resembles a domain or mailbox. Stdin and `.eml` carry original messages.
A `.json` file supplies trusted observations. Local inputs stay offline.
The limits are 4 MiB per input, 256 KiB for headers and 32 DKIM signatures.

An original message requires one usable From mailbox for domain attribution.
Internationalized domains use their ASCII form for comparison. A standalone
`.eml` can produce a format finding without a usable author. A pipe needs a
usable author. A valid signature keeps its original position even when a
sibling header is malformed. Relay declarations alone cannot establish TLS.

`--dkim-key` accepts one saved dnspython TXT response in text or `.wire` form.
It checks matching RSA-SHA256 or Ed25519-SHA256 signatures. An explicit key
with no matching supported signature exits 4. A failed verification is a
finding. Exit 0 means the report was written.

```sh
receipt=tests/fixtures/email/delivery.json
qureddy scan email "$receipt" --format cbom -o email.cdx.json
qureddy scan email "$receipt" --format nuclei -o email.nuclei.jsonl
qureddy scan email "$receipt" --format csv -o email.csv
qureddy scan email "$receipt" --output-dir ./mail-run
# With the report tools installed
qureddy scan email "$receipt" --format html --format pdf
```

The saved delivery contains a DKIM verifier result, signing key fingerprint, SMTP
session, published policy and report destinations. Saved Postmaster data is optional.
No raw message, server connection or Google authorization is required for import.
An absent report has coverage `not_run`. A message grade is independent of
the domain policy grade. Each signature keeps its saved verdict separately from the
method and key policy. A repeated key can have both passing and failing signatures.

Use `local.transport.outcome` to distinguish `encrypted`, `plaintext`,
`starttls_unavailable`, `starttls_failed` and `unknown`. Preserve partial fields
when known. Only a TLS version and cipher together establish a negotiation.
The NIST inventory includes a classified recorded group. A single receipt
cannot establish the range of exchanges a service offers.

For saved Google v2 data, provide `postmaster_v2.domain` and either `compliance`
or a DAILY `request` with `pages`, or both. Exact-domain deliverability and
unsubscribe verdicts are independent from requirement rows. A zero-row CSV
or empty Nuclei export can accompany a failed, incomplete or empty response.
Check `coverage` in JSON or the final JSONL summary for the reason.

Use `rich4` (default), `rich`, `json`, `jsonl`, `cbom`, `nuclei`, `markdown`, `csv`,
`sarif`, `ocsf`, `html` or `pdf`. The 140-column CSV leaves the domain port empty. The standard
bundle contains JSON, JSONL, CBOM, CSV, Rich, two Markdown views and a manifest.
Repeat `--format` to add HTML, PDF, Nuclei, SARIF or OCSF to that bundle.
See [output formats](#10-output-formats) for file names and prerequisites.

For saved key metadata use `RSA` with `rsa-sha256` or `Ed25519` with a 256-bit
key and `ed25519-sha256` ([RFC 8463 §3](https://www.rfc-editor.org/rfc/rfc8463.html#section-3)).
The importer preserves historical `rsa-sha1` reports and labels the prohibition
in [RFC 8301 §3.1](https://www.rfc-editor.org/rfc/rfc8301.html#section-3.1).
In normalized Postmaster reports, use the
[Google v2 metric filters](https://developers.google.com/workspace/gmail/postmaster/reference/rest/v2/MetricDefinition)
for authentication, TLS direction and delivery errors. Supply an empty filter for
spam rates. A domain, day and metric may have only one value per filter.

JSONL includes a summary. Nuclei preserves each finding’s severity. Select
**Nuclei Scan** with minimum severity **Info** in DefectDojo. Use a separate
test engagement. Nuclei puts the canonical finding hash in `matcher-name`
so DefectDojo can distinguish runtimes and ports on the same host. Read
algorithms, versions and groups from `extracted-results`. Match evidence IDs
within one scan and finding hashes across runs. Live observations can change
evidence IDs between runs.

CSV preserves the score of the subject behind each finding. For example,
a message row and a DNS row can have different grades. Look for
`quscore_smtp_tls_points`, `quscore_peer_points`, `quscore_signature_points`
and `quscore_dkim_points` in `Description`. An absent contribution means
there was no measurement. A zero means the assessment awarded no points.
[Compare all nine recorded exports](../../tests/artifacts/README.md#2-compare-the-reports).

With the locked development environment and the optional converter installed,
run `sh scripts/check-email.sh` to exercise all twelve format values without a build.
It retains the reports in a temporary directory. Email HTML and PDF display
the primary grade when available and label any separate DNS assessment in
the recommendation. They preview up to three findings. Use JSON for full
evidence and score factors. PDF validation requires Poppler’s `pdftotext` on PATH.
An incompatible converter fails with exit 70 and leaves an existing file intact.
The full script checks both inventory orders for [#1590](https://github.com/BreachSAFE/qureddy/issues/1590).

### Local mail DNS

Use a native installation with the [loopback DNS mapping](email-profiles.md)
and an existing message in MailHog. Run from a directory without a file
named after the domain.

```sh
qureddy scan dns qureddy.test --format rich4 -vvv
qureddy scan email qureddy.test --format rich4 -vvv
qureddy scan email qureddy.test --inbox http://127.0.0.1:8025 --format rich4 -vvv
```

The first command reads policy TXT, CAA, MX and applicable SMTP TLSA records. It
returns 2 if all responses are unusable. The second evaluates mail policy.
The third adds the latest matching original and checks its available signing
keys. Reading an inbox does not measure SMTP. Use the MailHog HTTP port here.

In the email report, inspect `SMTP DANE publication` separately from DNS
collection. An unsigned negative response can leave publication unresolved.
The optional [local HTTPS service](email-profiles.md#collect-an-original-from-a-test-inbox)
uses `sts_port` for MTA-STS. A failed retrieval appears in coverage and
leaves the DNS indicator visible. Any unresolved control keeps a numeric
policy subtotal provisional. Check `policy_gaps` for the reasons and
`quscore_reason` for the possible range. Only a resolved policy can earn
a letter.

Policy and message QuScores have separate scopes. **SMTP transport · Not
assessed** means no SMTP session was measured. A recorded session describes
only its own route. The report provides no combined domain grade.

From a checkout with the CLI and jq on PATH, run
`bash scripts/check-live-dnssec.sh qureddy.test` to verify the live resolver
and its evidence links. On the standard plaintext lab port 15553 the script
also requires TLS for two calls using a temporary configuration. Both must
exit 2 with failed coverage. It leaves your configuration untouched.

To include a live message, run
`bash scripts/check-live-mailhog.sh qureddy.test`. Each check contacts the
running services. The script prints DNS response states, message and policy
scores, linked signing lookups, OCSF finding counts and CBOM DNS counts.
It checks that only positive answers carry an RRset digest. It never sends
mail, changes messages or reads an example file.

Run `uv run --locked python scripts/check_live_finding_exports.py` to compare
JSON, SARIF and OCSF from a single MailHog collection. The check prints
counts for populated fields so you can tell which values the message
actually exercised.

To check score separation across JSONL, CSV, CBOM, Nuclei and OCSF, keep
the same message in MailHog and use the plaintext lab mapping. The route
check records an unavailable loopback HTTPS request and verifies that
JSON and CSV preserve its status. The last command checks the [signed lab](../architecture/dns-evidence.md#live-mail-dns-trust)
and HTTPS policy retrieval. It requires `insecure-mailhog` and
`qureddy-mail-test-dns` on Docker's default bridge, the two pinned CoreDNS
and NGINX images cached locally, jq, OpenSSL and Unbound.
For a container named `mailhog`, set `QUREDDY_MAILHOG_CONTAINER=mailhog`.
The DNS checks count TLSA questions, positive answer sets and published
association digests separately. An authenticated negative response can be
secure while contributing zero associations.

```sh
uv run --locked bash scripts/check-live-mail-scores.sh
uv run --locked python scripts/check_live_route_score.py
uv run --locked bash scripts/check-live-mail-trust.sh
```

These focused checks use the same local services. The delivery check
requires a signed message that verifies and an unsigned message among
the first 20 MailHog sender matches for `qureddy.test`. It checks replay
in memory. The DNS checks start temporary local services. The DMARC
check captures fresh answers in private receipts and removes them on exit.

```sh
uv run --locked python scripts/check_live_delivery_replay.py
uv run --locked bash scripts/check-live-mail-trust.sh --dane-routes
uv run --locked bash scripts/check-live-dmarc.sh
uv run --locked bash scripts/check-live-dns-reports.sh
```

The last check compares SARIF and OCSF against the same live DNS
observations in both finding orders. Group results by `dns.dnssec.bogus`.
Read `probe_identity` for the question and `finding_type` for the
source of the alert. Both fields appear in SARIF result `properties`
and as named OCSF enrichments. For example, `.reported_ede` records
a reported diagnostic. It leaves the DNSSEC status indeterminate.

In Rich output, use `-vvv` to compare the full TLSA digests with the
certificate or public key. Check DNSSEC status alongside each digest.

If your OCSF import filters by class, include
[Detection Finding 2004](https://schema.ocsf.io/1.6.0/classes/detection_finding)
for observations without a mapped CWE, including endpoints with a port.
These events use `severity_id` and omit `vulnerabilities`. Findings with a
mapped CWE use [Vulnerability Finding 2002](https://schema.ocsf.io/1.6.0/classes/vulnerability_finding).
Each event contains one `vulnerabilities[]` entry per CWE, in source order.
Read the full identifier, such as `CWE-327`, from each entry’s `cwe.uid`.

Both classes use `status_id` for the finding lifecycle. Read the original
QuReddy confidence from `data.confidence` in the enrichment named
`confidence`. The OCSF 1.6.0 base schemas for
[2002](https://schema.ocsf.io/schema/1.6.0/classes/vulnerability_finding?profiles=)
and [2004](https://schema.ocsf.io/schema/1.6.0/classes/detection_finding?profiles=)
exclude top-level `confidence_id`.

Match `finding_info.uid` to the JSON finding ID. In the enrichment named
`finding_info.uid`, use `data.finding_hash` to correlate repeated scans.
The same object carries `scan_id`, `asset_id`, ordered `evidence_ids` and
any assigned `cwe_ids`. SARIF exposes the same hash in
`results[].fingerprints.finding_hash` and CWEs in `results[].taxa`.
Both the OCSF finding enrichment and SARIF result `properties` retain
`cvss_score` and `cvss_metrics` independently when supplied. A missing score
stays absent. A supplied zero stays numeric.

For a batch of email deliveries, match each finding to its JSON asset by
`asset_id`. SARIF uses that asset’s locator as the result’s artifact URI.
OCSF puts it in `resources[0].uid` and keeps the parent domain in
`resources[1]` for delivery findings. The `qureddy_assessment` enrichment
points to the first resource. Its `data` gives the method, scope and status.
Numeric scores include direction (`higher_is_better`) and bounds (300–850).
A provisional policy subtotal omits `quscore_rating`.

In SARIF, `runs[].properties` records the scan target in
`qureddy:target.locator`. When present, `qureddy:assessment` describes the
run assessment and `qureddy:assessment.locator` identifies what it grades.
For example, a domain scan can select one delivery as its primary assessment.
A run with no findings retains its assessment without creating an alert.
OCSF emits one event per finding, so an empty result produces an empty file.

### Saved DNS snapshots

```sh
qureddy scan dns tests/fixtures/dns/snapshot.json -vvv
qureddy scan dns tests/fixtures/dns/snapshot.json --format json --compact -o dns-report.json
```

`scan dns FILE` imports a local [snapshot](../../tests/fixtures/dns/snapshot.json).
Existing files, explicit paths and names ending in `.json` stay offline.
Use `--offline` to require a file.
For [live DNS](#mail-domain-dns), supply a domain alone. A `.test` name
requires a [configured lab zone](#local-mail-dns).

The input is a UTF-8 JSON object containing exactly `domain` and `dns`, up to
4 MiB. Supply an ASCII domain name and an array of 1–256 questions. Each
normalized owner and type pair must be unique. Snapshot owners must equal
the domain or be a descendant on a label boundary. Only live collection
can follow an MX record to a third-party host for its TLSA question.

| Field | Accepted input |
| --- | --- |
| `name`, `rrtype` | Owner name and `TXT`, `CAA`, `MX`, `TLSA` or `RRSIG` |
| `source`, `observed_at` | Source label and timestamp with a UTC offset |
| `status` | `answer` by default, or `nodata`, `nxdomain` or `error` |
| `values` | A nonempty array of record strings for an answer. Omit or use an empty array for other states. |
| `ds_queries`, `dnskey_queries` | Additional DS and parent DNSKEY requests for the question. Live counts include each attempt once. |
| `optout_span` | Optional name covered by a verified NSEC3 Opt-Out interval. This insecure path does not prove a child delegation exists. |
| `alias_target_missing` | True if NXDOMAIN denies the alias destination while the queried name exists. |
| `unsigned_delegation` | Optional enclosing child zone for an `insecure` observation. On import, the source owns this claim. |
| `dnssec` | Source-reported `secure`, `insecure`, `bogus` or `indeterminate`. Defaults to `indeterminate`. A lookup error cannot establish `secure` or `insecure`. |
| `ede_codes` | Optional array of up to 32 numeric extended DNS error codes (0–65535) on failed questions only. Omit resolver text. |
| `ttl` | Optional lifetime in seconds |

Rich4 is the default. `--format rich` selects the same view. `--format json`
emits the [canonical report](json-schema.md). Use `--compact` to minify JSON
and `-o FILE` to save it. Use `--format rich4 --format json -o dns-reports`
to save both views from one run. Use `--output-dir dns-reports` for a standard bundle.
Owners, source labels and record digests remain visible. The report excludes record values and the input filename.

For RRSIG answers, inspect `evidence[].dns.details[].time_state` in JSON.
The time window uses the recorded observation time. An in-window signature
still needs cryptographic verification. The signer name and signature bytes
are omitted from the report.

A successful import returns 0 even when the original lookup failed. Check
`coverage` for availability and `evidence[].dns.status` for each response.
Invalid input or an output that aliases the input exits 4. Chain validation
is `not_run`. The [DNS report](../architecture/dns-evidence.md) explains
why a saved snapshot alone has no numeric QuScore.

## 3. `qureddy scan ssh`

```text
qureddy scan ssh [OPTIONS] TARGET
```

| Argument | Requirement |
| --- | --- |
| `TARGET` | Required SSH target; see [target syntax](#9-target-syntax) |

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--format` | [output format](#10-output-formats) | `rich` | Repeat to select several reports from one scan |
| `--output`, `-o` | path | format default | Name one file or select a directory for the requested formats |
| `--output-dir` | directory | none | Write the standard bundle, requested extras and manifest |
| `--compact` | flag | off | Minify `--format json` or `cbom` to a single line; JSONL is always one object per line |
| `--min-severity` | `critical`, `high`, `medium`, `low`, or `info` | none | Rich output only: hide findings below this severity; machine formats stay complete |
| `--timeout` | integer `1..300` | `8` | Socket timeout in seconds |
| `-v`, `-vv`, `-vvv`, `--v`, `--vv`, `--vvv`, `--verbose` | count | `0` | Equivalent aliases: level 1 INFO, level 2 DEBUG, level 3 DEBUG plus traceability detail; `--verbose` is repeatable |
| `--json-logs` | flag | off | Write structured diagnostic logs to standard error |
| `-q`, `--quiet` | flag | off | Suppress non-error diagnostic logs |
| `--deterministic` | flag | off | Omit per-run identity (serial, timestamps, scan id and timing) so the CBOM or JSON is byte-identical across runs for content addressing |
| `-h`, `--help` | flag | n/a | Print SSH help and exit |

The SSH scanner reads the server identification and KEXINIT offer through a
direct socket. It does not run OpenSSL, authenticate, or open an SSH session.

Examples:

```bash
qureddy scan ssh github.com
qureddy scan ssh sftp.vendor.example:2222
qureddy scan ssh ssh://github.com:22 --format json
qureddy scan ssh sftp://sftp.vendor.example:2222 --format cbom
```

## 4. `qureddy scan tls`

```text
qureddy scan tls [OPTIONS] TARGET
```

| Argument | Requirement |
| --- | --- |
| `TARGET` | Required TLS target; see [target syntax](#9-target-syntax) |

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--sni` | text | target hostname | Override TLS Server Name Indication; required for IP targets that need a virtual host |
| `--starttls` | `smtp`, `pop3`, `imap`, `ftp`, `xmpp`, `xmpp-server`, `telnet`, `irc`, `mysql`, `postgres`, `lmtp`, `nntp`, `sieve`, or `ldap` | none | Upgrade a cleartext service before TLS; use the service's cleartext port, such as SMTP `587` rather than implicit-TLS `465` |
| `--openssl` | path | automatic | Select a supported OpenSSL 3.5.x LTS binary (minimum 3.5.8) |
| `--format` | [output format](#10-output-formats) | `rich` | Repeat to select several reports from one scan |
| `--output`, `-o` | path | format default | Name one file or select a directory for the requested formats |
| `--output-dir` | directory | none | Write the standard bundle, requested extras and manifest |
| `--compact` | flag | off | Minify `--format json` or `cbom` to a single line |
| `--min-severity` | `critical`, `high`, `medium`, `low`, or `info` | none | Rich output only: hide findings below this severity; machine formats stay complete |
| `--timeout` | integer `1..300` | `30` | Timeout for each probe in seconds |
| `--retry-on` | `CATEGORY[,CATEGORY...]` | none | Retry only the named allowlisted categories: `middlebox_or_mtu_failure`, `parse_no_group`, `target_connect_failed`, or `tls_handshake_failed` |
| `--retries` | integer `0..3` | `0` | Additional attempts; requires `--retry-on` |
| `--retry-delay` | float `0.0..10.0` | `1.0` | Delay between attempts in seconds |
| `-v`, `-vv`, `-vvv`, `--v`, `--vv`, `--vvv`, `--verbose` | count | `0` | Equivalent aliases: level 1 INFO, level 2 DEBUG, level 3 DEBUG plus command traceability; `--verbose` is repeatable |
| `--json-logs` | flag | off | Write structured diagnostic logs to standard error |
| `-q`, `--quiet` | flag | off | Suppress non-error diagnostic logs |
| `--log` | path | standard error | Capture the run's structured logs to a file at INFO and above; honors `--json-logs`; `-q` only quiets stderr and does not empty the explicit log; standard output stays the `--format` data channel; a bad path exits `4` |
| `--deterministic` | flag | off | Omit per-run identity (serial, timestamps, scan id and timing) so the CBOM or JSON is byte-identical across runs for content addressing |
| `-h`, `--help` | flag | n/a | Print TLS help and exit |

`--timeout` applies to each capability, handshake, legacy protocol, and
certificate probe. Total wall time can exceed the option value.

Examples:

```bash
qureddy scan tls pq.cloudflareresearch.com
qureddy scan tls mail.example.com:587 --starttls smtp
qureddy scan tls ldap.example.com:389 --starttls ldap
qureddy scan tls 1.1.1.1:443 --sni one.one.one.one
qureddy scan tls tls-v1-2.badssl.com:1012 --format json
qureddy scan tls tls-v1-2.badssl.com:1012 --format json --compact --output scan.json
qureddy scan tls tls-v1-2.badssl.com:1012 --output-dir evidence/run-001
qureddy scan tls tls-v1-2.badssl.com:1012 --min-severity medium
qureddy scan tls tls-v1-2.badssl.com:1012 --format cbom
qureddy scan tls tls-v1-2.badssl.com:1012 --openssl /absolute/path/to/openssl
qureddy scan tls tls-v1-2.badssl.com:1012 --retry-on tls_handshake_failed --retries 3
qureddy scan tls smtp.gmail.com:587 --starttls smtp
qureddy scan tls ldap.example.com:389 --starttls ldap
```

## 5. `qureddy scan ike`

```text
qureddy scan ike [OPTIONS] TARGET
```

| Argument | Requirement |
| --- | --- |
| `TARGET` | Required IKE target; see [target syntax](#9-target-syntax) |

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--ike-scan` | path or command | `ike-scan` | Select the stock executable |
| `--nat-t` | flag | off | Probe RFC 3947 framing on UDP/4500 first and use the target port as fallback per exchange mode |
| `--source-port` | integer `0..65535` | `0` | Override the UDP source port; `0` selects 500 direct or 4500 with NAT-T, and binding 500 may require privilege |
| `--format` | [output format](#10-output-formats) | `rich` | Repeat to select several reports from one scan |
| `--output`, `-o` | path | format default | Name one file or select a directory for the requested formats |
| `--output-dir` | directory | none | Write the standard bundle, requested extras and manifest |
| `--compact` | flag | off | Minify JSON or CBOM output |
| `--min-severity` | severity | none | Filter the Rich findings table only |
| `--timeout` | integer `1..300` | `8` | Per-probe timeout in seconds |
| `-v`, `-vv`, `-vvv`, `--v`, `--vv`, `--vvv`, `--verbose` | count | `0` | Select INFO, DEBUG, or command traceability detail; `--verbose` is repeatable |
| `--json-logs` | flag | off | Write structured diagnostic logs to standard error |
| `-q`, `--quiet` | flag | off | Suppress non-error diagnostic logs |
| `--deterministic` | flag | off | Omit per-run CBOM identity for stable bytes |
| `-h`, `--help` | flag | n/a | Print IKE help and exit |

Examples:

```bash
qureddy scan ike free-nl.hide.me
qureddy scan ike free-nl.hide.me --nat-t
qureddy scan ike free-nl.hide.me --nat-t --format cbom
qureddy scan ike 192.0.2.10 --source-port 500 --format json
```

The stock backend emits low-confidence, tool-reported discovery evidence. It does not establish
an accepted proposal, authentication, Child-SA/ESP/AH posture, favorable post-quantum readiness,
or overall IPsec HNDL protection.

## 6. `qureddy scan wallet`

```text
qureddy scan wallet [OPTIONS] ADDRESS
```

| Argument | Requirement |
| --- | --- |
| `ADDRESS` | Required public Bitcoin, Litecoin, or Ethereum address |

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--type` | `bitcoin`, `litecoin`, or `ethereum` | inferred | Select the chain; the address is validated against it |
| `--format` | [output format](#10-output-formats) | `rich` | Repeat to select several reports from one scan |
| `--output`, `-o` | path | format default | Name one file or select a directory for the requested formats |
| `--output-dir` | directory | none | Write the standard bundle, requested extras and manifest |
| `-v`, `-vv`, `-vvv`, `--v`, `--vv`, `--vvv`, `--verbose` | count | `0` | Select INFO, DEBUG, or command traceability detail; `--verbose` is repeatable |
| `-h`, `--help` | flag | n/a | Print wallet help and exit |

Examples:

```bash
qureddy scan wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
qureddy scan wallet bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0
qureddy scan wallet 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045 --format cbom
qureddy scan wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa --output-dir ./run
```

The wallet scanner queries a configured public indexer or RPC endpoint for the
address. It never accepts a private key, signs a transaction, proves ownership,
or infers a balance from a hard-coded value. Bitcoin, Litecoin, and Ethereum
accounts use classical secp256k1 signatures and therefore report NIST level 0;
the scan separately records whether public key material was observed.

Indexer and RPC calls use a fixed 12-second socket timeout. Each provider
certificate lookup attempt uses the same limit. Multiple calls
and fallback to another default provider can extend the total scan time.
The wallet command has no timeout or retry options.

## 7. `qureddy scan dir`

```text
qureddy scan dir [OPTIONS] REFERENCE
```

| Argument | Requirement |
| --- | --- |
| `REFERENCE` | Required readable directory containing artifact files |

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--timeout` | integer `1..300` | `120` | Theia subprocess timeout in seconds |
| `--output` | path | standard output | Write Theia's CycloneDX CBOM to a file; standard output stays empty |
| `-h`, `--help` | flag | n/a | Print directory-scan help and exit |

`QUREDDY_THEIA`, when set, selects the `cbomkit-theia` executable instead of
the copy found on `PATH`. The command emits CycloneDX only; diagnostics remain
on standard error.

The command inventories artifact bytes with Theia and emits Theia's validated CycloneDX CBOM
unchanged. Diagnostics are written to standard error.

The artifact lane preserves the `specVersion` and component model supplied by
Theia. It does not apply QuReddy's endpoint CBOM renderer.

Example:

```bash
qureddy scan dir /opt/application --output application.cdx.json
```

## 8. `qureddy scan image`

```text
qureddy scan image [OPTIONS] REFERENCE
```

| Argument | Requirement |
| --- | --- |
| `REFERENCE` | Required OCI image reference such as `registry.example/app:tag` |

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `--timeout` | integer `1..300` | `120` | Theia subprocess timeout in seconds |
| `--output` | path | standard output | Write Theia's CycloneDX CBOM to a file; standard output stays empty |
| `-h`, `--help` | flag | n/a | Print image-scan help and exit |

`QUREDDY_THEIA`, when set, selects the `cbomkit-theia` executable instead of
the copy found on `PATH`. Image scans also require access to the image runtime,
normally through the Docker socket described in the Docker guide.

The command requires Theia's image runtime access. In the container, this normally means a
read-only Docker socket mount plus access to its socket group. It emits Theia's validated
CycloneDX CBOM unchanged and writes diagnostics to standard error.

Example:

```bash
qureddy scan image ghcr.io/example/application:latest --output application.cdx.json
```

## 9. Target syntax

### TLS

Accepted forms:

```text
example.com
example.com:8443
tls://example.com
https://example.com:8443
1.1.1.1:443
[2001:db8::1]:443
```

TLS defaults to port `443`. Credentials, paths, query strings, fragments, and
foreign schemes are rejected before a probe runs. Use brackets around IPv6
when a port is present.

### SSH

Accepted forms:

```text
example.com
example.com:2222
ssh://example.com
sftp://example.com:2222
[2001:db8::1]:22
```

SSH defaults to port `22`. Only `ssh://` and `sftp://` schemes are accepted.
Credentials, paths, query strings, fragments, and foreign schemes are rejected
before DNS or socket access.

### IKE

Accepted forms:

```text
vpn.example.com
vpn.example.com:4500
ike://vpn.example.com
ike://[2001:db8::1]:500
```

IKE defaults to UDP/500. Credentials, paths, query strings, fragments, and foreign schemes are
rejected before the external tool runs.

## 10. Output formats

TLS, SSH, IKE, certificate, wallet, DNS and email scans accept the formats below.
Directory and image scans produce a CycloneDX CBOM through Theia.

| Format | Standard file name | Contents |
| --- | --- | --- |
| `rich4`, `rich` | `scan.rich.txt` | Terminal report with coverage, findings and evidence |
| `json` | `scan.json` | Full scan with schema version `qureddy.scan.v1` |
| `cbom` | `scan.cdx.json` | CycloneDX 1.7 cryptographic inventory |
| `jsonl` | `scan.jsonl` | Findings, explicit TLS 1.3 suite probes when present and a final scan summary |
| `nuclei` | `scan.nuclei.jsonl` | Nuclei events for DefectDojo and compatible parsers |
| `sarif` | `scan.sarif` | Rules and findings for code review |
| `ocsf` | `scan.ocsf.jsonl` | One OCSF event per finding |
| `markdown` | `scan.md` | Markdown summary of the scan |
| `pdf` | `report.pdf` | Executive PDF report |
| `html` | `report.html` | Standalone HTML report |
| `csv` | `scan.csv` | 140-column CSV for ArcherySec's Prisma CSPM importer |

Repeat `--format` to collect once and write selected files from that result.
QuReddy writes each format once. Both `--format rich` and `--format rich4`
use the Rich4 renderer. A single `--format rich` terminal report adds an
alias warning on stderr. Use `--format rich4` to skip the warning. Selecting
both in file mode produces one `scan.rich.txt`. HTML and PDF use the same CBOM.

| Destination | What QuReddy writes |
| --- | --- |
| No output option | One format goes to stdout, except HTML and PDF which use the file names above. Multiple formats go to files in the current directory. |
| `-o FILE` | One format with a custom file name. |
| `-o DIR` | Only the requested formats, using standard file names. For one format, create the directory first. For multiple formats, QuReddy can create it. |
| `--output-dir DIR` | Standard bundle, requested extras and a manifest with SHA-256 hashes. Use a fresh directory per run. |

Use either `-o` (`--output`) or `--output-dir`. Combining them exits 4.

```mermaid
flowchart TD
    accTitle: Choosing a destination for multiple formats
    accDescr: With repeated format flags, QuReddy saves the requested files in the current directory or the directory named by -o. The output directory option adds the standard bundle and a manifest.
    Formats["Repeat --format"]:::focus --> Choice{"Destination"}
    Choice -->|None| Current["Current directory"]
    Choice -->|"-o DIR"| Selected["Named directory"]
    Current --> Files["Requested files only"]:::result
    Selected --> Files
    Choice -->|"--output-dir DIR"| Bundle["Standard bundle and extras"]
    Bundle --> Manifest["SHA-256 manifest"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

The [Docker build](../how-to/docker.md#save-html-and-pdf-together) includes
the report tools. For a native install, build
[`breachsafe-pdf` from the same checkout](../../third_party/breachsafe-pdf/README.md#build-and-run)
and put the binary on PATH. PDF output needs WeasyPrint. Email PDF validation
also needs Poppler's `pdftotext`. If an old converter drops a number or the
assessment scope, QuReddy rejects the document before writing it.

### CSV examples

```bash
# TLS scan to CSV file
qureddy scan tls example.com --format csv -o scan.csv

# SSH scan to stdout
qureddy scan ssh github.com --format csv

# IKE scan to CSV
qureddy scan ike vpn.example.com --format csv -o ike-results.csv

# STARTTLS SMTP to CSV
qureddy scan tls smtp.gmail.com:587 --starttls smtp --format csv -o smtp.csv

# Certificate file to CSV
qureddy scan cert server.pem --format csv -o certs.csv
```

The CSV contains 140 columns covering Prisma CSPM core fields, finding metadata,
evidence details, certificate properties, IKE/wallet fields, target info, scan
metadata, and summary statistics including NIST quantum security levels and QuScore.

Prisma importers can discard the extra QuReddy columns. `Description` keeps
the assessment reason in prose before the final bracketed tags. Split the
bracket contents on ` | ` and each score tag on its first `:`. A provisional
policy subtotal has no letter grade, for example `QuScore:625` with
`quscore_method:email-policy-v3`, `quscore_scope:policy` and
`quscore_status:provisional`. An ungraded row omits the `QuScore` tag.
Measured zeros remain explicit.

Where available, `--compact` minifies JSON or CBOM. The `--min-severity` filter affects only the Rich findings table.
Directory and image scans return the CBOM produced by CBOMkit Theia.

`--output-dir` writes `scan.json`, `scan.cdx.json`, `scan.jsonl`, `scan.csv`, `scan.rich.txt`,
`scan.md`, `cbom.md` and `manifest.json` from a single result. The manifest
records file hashes. Add `--format nuclei` to the bundle command to save
`scan.nuclei.jsonl` for a DefectDojo **Nuclei Scan** import. The native
`scan.jsonl` includes a summary that the Nuclei parser does not expect. See the [sample reports](../how-to/sample-output.md).

## 11. Output streams

Multiple formats, HTML and PDF go to files. Other single formats use
standard output unless you select a file, directory or bundle.
Diagnostic logs and operator hints go to standard error.

For a single `json` or `cbom` report on stdout, the default logging
settings preserve one parseable document. A successful machine scan without explicit
verbosity leaves standard error empty. On failures, standard output still
contains the structured result and standard error may contain an operator
hint.

Under shell-level `2>&1`, the default machine modes suppress the courtesy hint
so the merged stream remains parseable. Explicit `-v`, `-vv`, or `-vvv` logs
are diagnostics and must remain on a separate stream.

## 12. Exit codes

| Code | TLS | SSH | IKE | Wallet | Meaning |
| --- | --- | --- | --- | --- | --- |
| `0` | yes | yes | yes | yes | Scan completed |
| `2` | yes | yes | yes | yes | Target connection, handshake, timeout, or parse failed |
| `3` | yes | no | yes | no | Required local executable is missing or unusable |
| `4` | yes | yes | yes | yes | Usage or configuration error |
| `70` | yes | process fallback | process fallback | process fallback | Internal QuReddy error |

Live `scan dns` writes a report and exits 2 if every DNS response is unusable.
Email exits 2 when an SMTP connection or TLS verification fails, inbox
collection fails or mail policy DNS is unavailable.
An individual failed signature can appear in a completed report with exit 0.
See the [exit code reference](exit-codes.md) for branching examples.

## 13. Environment variables

| Variable | Scope | Meaning |
| --- | --- | --- |
| `QUREDDY_EMAIL_DIR` | Email | Directory containing domain profiles and optional public keys |
| `QUREDDY_EMAIL_INBOX` | Email | MailHog or IMAPS URL for a dedicated inbox |
| `QUREDDY_EMAIL_USER` | Email | IMAPS login. Enter the app password at the terminal prompt. |
| `QUREDDY_OPENSSL` | TLS | OpenSSL path used when `--openssl` is absent |
| `QUREDDY_LEGACY_OPENSSL` | TLS | Optional override for the isolated OpenSSL 1.0.2u runtime used by the default legacy-cipher and legacy-protocol lane; macOS auto-discovery checks `/opt/homebrew/opt/openssl@1.0/bin/openssl` first |
| `QUREDDY_THEIA` | Directory and image artifact scans | `cbomkit-theia` path used instead of the executable on `PATH` |
| `QUREDDY_ESPLORA_URL` | Bitcoin, Litecoin wallet | Replace the public Esplora indexer base URL |
| `QUREDDY_ETH_RPC` | Ethereum wallet | Replace the public Ethereum JSON-RPC endpoint |
| `QUREDDY_BLOCK_INTERNAL_TARGETS` | TLS, SSH, and IKE | Set to `1` to reject literal internal, loopback, link-local, reserved, multicast, unspecified, and known metadata-hostname targets before probing |
| `NO_COLOR` | Rich output and logs | Any value disables ANSI color |

OpenSSL selection order is `--openssl`, then `QUREDDY_OPENSSL`, then
`openssl` on `PATH`.

## 14. Related documentation

- [Install and troubleshoot](../how-to/install.md)
- [Scan an IKE endpoint](../how-to/scan-ike.md)
- [Exit codes](exit-codes.md)
- [Failure categories](failure-categories.md)
- [JSON output](json-schema.md)
- [CBOM output](cbom.md)
