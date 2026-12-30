# CLI reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

Choose a scanner by its input, then select the [outputs](#10-output-formats)
you need from one run. Check [exit codes](#12-exit-codes) before interpreting
the report.

## Contents

1. [Root command](#1-root-command)
   - [`qureddy capabilities`](#qureddy-capabilities)
2. [`qureddy scan`](#2-qureddy-scan)
   - [Offline certificates](#offline-certificates)
   - [DNS and email options](#dns-and-email-options)
   - [Mail domain DNS](#mail-domain-dns)
   - [SMTP server targets](#smtp-server-targets)
   - [Saved email evidence](#saved-email-evidence)
   - [Local mail DNS](#local-mail-dns)
   - [Saved DNS snapshots](#saved-dns-snapshots)
3. [`qureddy scan ssh`](#3-qureddy-scan-ssh)
4. [`qureddy scan tls`](#4-qureddy-scan-tls)
5. [`qureddy scan ike`](#5-qureddy-scan-ike)
6. [`qureddy scan wallet`](#6-qureddy-scan-wallet)
7. [`qureddy scan dir`](#7-qureddy-scan-dir)
8. [`qureddy scan image`](#8-qureddy-scan-image)
9. [Target syntax](#9-target-syntax)
10. [Output formats](#10-output-formats)
    - [Nuclei and email exports](#nuclei-and-email-exports)
    - [CSV examples](#csv-examples)
    - [SARIF and OCSF fields](#sarif-and-ocsf-fields)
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
| `--email` | As the first argument, invoke [`scan email`](#dns-and-email-options) with the remaining arguments |
| `--show-completion`, `--install-completion` | Print or install shell completion. These options are hidden in root help. |

| Command | Meaning |
| --- | --- |
| `help` | Print root help and exit |
| `scan` | Select TLS, SSH, IKE, certificate, DNS, email, wallet, directory or image scanning |
| `capabilities` | Report target-free local QuReddy and OpenSSL capabilities |

`qureddy --version` prints one line.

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
| `--openssl` | path | automatic | Select the local OpenSSL executable |
| `--timeout` | integer `1..300` | `30` | Timeout for each local capability command |
| `-h`, `--help` | flag | n/a | Print capability help and exit |

This example shows the `qureddy.capabilities.v1` response with shortened inventories.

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

When local inspection fails, the command exits `3`. The JSON response has
`status` set to `failed` and both `scanner` inventories set to `null`.
Check `openssl.failure_category` for the local failure when available.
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
| `cert` | [Inspect a PEM or DER file or directory offline](#offline-certificates) |
| `dns` | [Inspect a mail domain](#mail-domain-dns), [use local DNS](#local-mail-dns) or [read a saved snapshot](#saved-dns-snapshots) |
| `email` | Check [published policy](#mail-domain-dns) or [one SMTP connection](#smtp-server-targets), [collect from an inbox](email-profiles.md#collect-an-original-from-a-test-inbox) or [inspect saved mail](#saved-email-evidence) |
| `wallet` | Scan a public Bitcoin, Litecoin, or Ethereum account |
| `dir` | Scan artifact files in a directory with `cbomkit-theia` |
| `image` | Scan a container image with `cbomkit-theia` |

The Docker image includes Theia. Native installations need a separate
`cbomkit-theia` executable for `scan dir` and `scan image`.

### Offline certificates

```text
qureddy scan cert [OPTIONS] PATH
```

Supply one DER certificate or a PEM file containing only public certificate
blocks. The limit is 10 MiB per file. A named file can have any suffix.
A directory scan recursively includes files with no extension and files
ending in `.pem`, `.crt`, `.cer`, `.der` or `.cert`.

| Option | Default | Meaning |
| --- | --- | --- |
| `--openssl PATH` | `/opt/openssl/bin/openssl` | Use an explicit OpenSSL executable. Certificate scans ignore `QUREDDY_OPENSSL` and do not search `PATH`. |
| `--timeout SECONDS` | `30` | Allow 1–300 seconds per local OpenSSL operation |
| `--format`, `-o`, `--output-dir` | `rich` on stdout | Choose [formats and destinations](#10-output-formats) |
| `--compact`, `--deterministic`, `--min-severity` | Off | Minify JSON or CBOM, omit per-run CBOM identity or filter the Rich findings table |
| `-v`, `-vv`, `-vvv`, `--json-logs`, `-q` | Off | Increase detail, use structured logs or quiet diagnostics |

```sh
qureddy scan cert certificate.pem --openssl "$(command -v openssl)" --format json
```

[One certificate](../quscore-methods.md#5-offline-certificates) can earn a grade
for its subject key, issuer signature, usage and validity. Directories and
multi-certificate files retain the inventory. No trust path is validated.
Reports include local paths. Review them before sharing.
A missing path exits `4`, an unusable OpenSSL exits `3` and a scan with
no readable certificate exits `2`.

### DNS and email options

```text
qureddy scan dns [OPTIONS] SOURCE
qureddy scan email [OPTIONS] TARGET [FILE]
```

`scan dns` accepts a mail domain, web origin or saved DNS snapshot.
`scan email` accepts a domain, web origin, mailbox, SMTP endpoint,
message, receipt or `-` for stdin. The shortcuts `qureddy scan DOMAIN` and
`qureddy scan https://example.org/` select email. Use `scan dns` explicitly
for the DNS-only assessment.

| Option | Applies to | Meaning |
| --- | --- | --- |
| `--offline` | Both | Require saved input. For email this also disables configured profiles and automatic key lookup. |
| `--evidence FILE` | Email | Supply a message or receipt in place of the second positional argument. Use `-` for stdin. |
| `--dkim-key FILE` | Email | Verify a matching signature with a [saved TXT response](#saved-email-evidence). |
| `--inbox URL` | Email | Collect one original from a [dedicated inbox](email-profiles.md#collect-an-original-from-a-test-inbox). Requires a domain alone. |
| `--format`, `--output` (`-o`), `--output-dir` | Both | Choose [formats and destinations](#10-output-formats). The default is `rich4` on stdout. |
| `--compact`, `--deterministic`, `--min-severity` | Both | Minify JSON or CBOM, omit per-run CBOM identity or filter Rich findings. |
| `-v`, `-vv`, `-vvv`, `--v`, `--vv`, `--vvv`, `--verbose` | Both | Increase detail. Repeat `--verbose` for higher levels. |

### Mail domain DNS

Use the domain after `@` in the address. Run these examples with your own
domain and no [configured email input](email-profiles.md#choose-the-input).

```sh
qureddy scan dns example.org --format rich4 -vvv
qureddy scan email example.org --format rich4 -vvv
```

| Command | Live checks | Other connections |
| --- | --- | --- |
| `scan dns DOMAIN` | Direct TXT for SPF, DMARC, MTA-STS and TLS reporting, plus CAA, MX and SMTP TLSA | DNS only |
| `scan email DOMAIN` or `scan DOMAIN` | Mail policy including DMARC inheritance, BIMI, MX and SMTP TLSA | May fetch an [MTA-STS policy or BIMI logo](email-profiles.md#live-domain-checks) over HTTPS |

Both query SMTP TLSA for up to eight mail exchangers, which can include
third-party hosts. Neither command opens an SMTP session. To verify a
connection, specify an [SMTP server and port](#smtp-server-targets).

An HTTP(S) origin such as `https://example.org/` selects the exact hostname.
Only a single trailing slash is optional. Omit ports, credentials, paths,
queries and fragments. QuReddy never fetches the input URL. Use this form
for live DNS if a [local file](#saved-dns-snapshots) shares the domain name.

Inspect `evidence[].dns` for each question and `summary.quscore.factors`
for the corresponding units and evidence IDs. The [DNS policy grade](../quscore-methods.md#6-standalone-dns)
requires all seven decisions. A failed lookup can leave a gap. A confirmed
missing policy can earn zero. Use a [configured lab zone](#local-mail-dns)
for the following example.

```sh
qureddy scan dns qureddy.test --output-dir dns-reports -vvv
jq '.summary.quscore | {method, publication, coverage, units, gaps, score, rating, readiness_scope}' dns-reports/scan.json
```

Give `scan dns` the mail domain. A recursive resolver address such as
`1.1.1.1` or `8.8.8.8` is invalid as the scan target. To compare providers,
change the upstream forwarder in your local validating resolver and keep
the target domain the same.

Ordinary domains default to the system resolver, which leaves `dnssec` indeterminate.
For DNS over TLS, [configure a trusted validator](email-profiles.md#use-a-trusted-dns-validator).
Look for `loopback-validating-resolver` in `source`. When this resolver
fails, QuReddy never retries the lookup through system DNS.

For `scan email`, [input selection](email-profiles.md#choose-the-input)
determines whether the command reads stored evidence, contacts an inbox
or checks published policy. Use `--offline` with an explicit file or stdin
to bypass both configured profiles and automatic key lookup.

### SMTP server targets

Give `qureddy scan email` one server and port, or use an SMTP URL.
A bare hostname follows [domain input selection](email-profiles.md#choose-the-input).
A server and port bypass the configured profile and inbox.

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

Run these examples from the repository root. QuReddy infers the author
from `From`, even when a third party signed the mail. For provider-only
exports, it uses the Postmaster domain.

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

See [Nuclei and email exports](#nuclei-and-email-exports) for importer settings,
score fields and report limits.

For saved key metadata use `RSA` with `rsa-sha256` or `Ed25519` with a 256-bit
key and `ed25519-sha256` ([RFC 8463 §3](https://www.rfc-editor.org/rfc/rfc8463.html#section-3)).
The importer preserves historical `rsa-sha1` reports and labels the prohibition
in [RFC 8301 §3.1](https://www.rfc-editor.org/rfc/rfc8301.html#section-3.1).
In normalized Postmaster reports, use the
[Google v2 metric filters](https://developers.google.com/workspace/gmail/postmaster/reference/rest/v2/MetricDefinition)
for authentication, TLS direction and delivery errors. Supply an empty filter for
spam rates. A domain, day and metric may have only one value per filter.

### Local mail DNS

Set up a [loopback mail zone](email-profiles.md#configure-a-loopback-mail-zone)
in `test-dns.json`. For `scan dns`, use the exact configured apex. With
`scan email`, subdomains use the closest matching zone for policy and key
lookups. Only the apex gets MX and SMTP TLSA checks. A failed local DNS
request stays on loopback.

```sh
qureddy scan dns qureddy.test --format rich4 -vvv
qureddy scan email qureddy.test --format rich4 -vvv
qureddy scan email qureddy.test --inbox http://127.0.0.1:8025 --format rich4 -vvv
```

Run the first two commands without a saved file or configured email input.
The third requires a matching original in MailHog and its HTTP API port.
It adds the message and signing key checks to the policy assessment.

Review [SMTP DANE publication](../architecture/dns-evidence.md#reading-smtp-dane-coverage)
and DNS collection separately. An authenticated negative answer can be
secure while supplying no TLSA associations. An unsigned negative answer
can leave publication unresolved. In Rich output, `-vvv` shows full TLSA
digests. For the signed lab and HTTPS retrieval checks, see
[live mail DNS trust](../architecture/dns-evidence.md#live-mail-dns-trust).

### Saved DNS snapshots

```sh
qureddy scan dns tests/fixtures/dns/snapshot.json -vvv
qureddy scan dns tests/fixtures/dns/snapshot.json --format json --compact -o dns-report.json
```

`scan dns FILE` imports a local [snapshot](../../tests/fixtures/dns/snapshot.json).
Existing files, dangling links, explicit paths and names ending in `.json`
stay offline. `--offline` requires a file and rejects a web origin.
For [live DNS](#mail-domain-dns), supply a domain alone. A `.test` name
requires a [configured lab zone](#local-mail-dns).

The input is a UTF-8 JSON object containing exactly `domain` and `dns`, up to
4 MiB. Supply an ASCII domain name and an array of 1–256 questions. Each
normalized owner and type pair must be unique. Snapshot owners must equal
the domain or be a descendant on a label boundary. Live DNS can follow an MX record to a third-party host for its TLSA
question. An imported snapshot must keep those owner names in scope.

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
| `--deterministic` | flag | off | Omit per-run CBOM identity and timing. Native JSON keeps its scan ID and timestamps |
| `-h`, `--help` | flag | n/a | Print SSH help and exit |

The SSH scanner reads the server identification and KEXINIT offer over
a TCP socket, then closes the connection before login. The
[offer QuScore](../how-to/scan-ssh.md#4-read-the-verdict) uses the algorithms
advertised by that server. A hybrid offer can earn a grade while
`summary.readiness` stays `unknown`.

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
| `--starttls` | `smtp`, `pop3`, `imap`, `ftp`, `xmpp`, `xmpp-server`, `telnet`, `irc`, `mysql`, `postgres`, `lmtp`, `nntp`, `sieve`, or `ldap` | none | Use the listener’s [upgrade mode](starttls-profiles.md#3-profile-catalog) and pass its port explicitly. The default port remains `443`. |
| `--openssl` | path | automatic | Select a supported OpenSSL binary |
| `--skip-legacy-openssl` | flag | off | Skip the optional legacy OpenSSL helper. The primary runtime still runs its own probes. |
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
| `--deterministic` | flag | off | Omit per-run CBOM identity and timing. Native JSON keeps its scan ID and timestamps |
| `-h`, `--help` | flag | n/a | Print TLS help and exit |

`--timeout` applies to each capability, handshake, legacy protocol, and
certificate probe. Total wall time can exceed the option value.

The [endpoint QuScore](../quscore-methods.md#scoring-pillars) requires a successful
offer or negotiation that identifies the TLS version and cipher suite.
Use `summary.quscore.factors` to [compare the measured contributions](../how-to/sample-output.md#compare-saved-reports).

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
| `--nat-t` | flag | off | Try NAT-T on UDP/4500 first. For each mode with no observed reply, try the target port if it differs from 4500. |
| `--source-port` | integer `0..65535` | `0` | QuReddy passes `0` to `ike-scan --sport` for an ephemeral port in either mode. Specify a fixed source port if required. |
| `--format` | [output format](#10-output-formats) | `rich` | Repeat to select several reports from one scan |
| `--output`, `-o` | path | format default | Name one file or select a directory for the requested formats |
| `--output-dir` | directory | none | Write the standard bundle, requested extras and manifest |
| `--compact` | flag | off | Minify JSON or CBOM output |
| `--min-severity` | severity | none | Filter the Rich findings table only |
| `--timeout` | integer `1..300` | `8` | Per-probe timeout in seconds |
| `-v`, `-vv`, `-vvv`, `--v`, `--vv`, `--vvv`, `--verbose` | count | `0` | Select INFO, DEBUG, or command traceability detail; `--verbose` is repeatable |
| `--json-logs` | flag | off | Write structured diagnostic logs to standard error |
| `-q`, `--quiet` | flag | off | Suppress non-error diagnostic logs |
| `--deterministic` | flag | off | Omit per-run CBOM identity and timing. Native JSON keeps its scan ID and timestamps |
| `-h`, `--help` | flag | n/a | Print IKE help and exit |

Examples:

```bash
qureddy scan ike free-nl.hide.me
qureddy scan ike free-nl.hide.me --nat-t
qureddy scan ike free-nl.hide.me --nat-t --format cbom
qureddy scan ike 192.0.2.10 --source-port 500 --format json
```

Read the confidence on each discovery record. A reported exchange mode
does not establish an authenticated tunnel or Child SA protection.
[Silence or a rejection alone](failure-categories.md#1-category-table)
can exit `0` with `unknown` readiness. Only confirmed IKEv1 support
receives a [QuScore of 300 (F)](../how-to/scan-ike.md#5-interpret-the-result).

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
accounts use classical secp256k1 signatures and therefore report NIST level 0.
The scan records whether it observed public key material. Wallet reports
omit QuScore because public evidence cannot establish key custody or signing
practice. See `summary.quscore_reason`.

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

Directory and image scans both return Theia’s inventory. The
[adapter](../../src/qureddy/scanners/artifact/adapter.py) checks for a JSON
object with `bomFormat` set to `CycloneDX` and a string `specVersion`.
Full schema validation is separate. `--output` preserves Theia’s bytes.
On stdout the CLI adds a final newline if needed. Diagnostics go to stderr.

Theia failures, including a missing executable or a timeout, exit `2`.
An unwritable output file exits `4`. To inventory a readable directory,
replace the example path with your own.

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
| `--timeout` | integer `1..300` | `300` | Theia subprocess timeout in seconds |
| `--output` | path | standard output | Write Theia's CycloneDX CBOM to a file; standard output stays empty |
| `-h`, `--help` | flag | n/a | Print image-scan help and exit |

Theia must be able to access the image. See the [Docker setup](../how-to/docker.md#5-run-an-artifact-scan)
for local daemon access. The [directory command’s output and error rules](#7-qureddy-scan-dir)
also apply here. Replace the image reference with one you can read.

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
| `json` | `scan.json` | Full scan with schema version `qureddy.scan.v2` |
| `cbom` | `scan.cdx.json` | CycloneDX 1.7 cryptographic inventory |
| `jsonl` | `scan.jsonl` | Findings, explicit TLS 1.3 suite probes when present and a final scan summary |
| `nuclei` | `scan.nuclei.jsonl` | Nuclei events for DefectDojo and compatible parsers |
| `sarif` | `scan.sarif` | Rules and findings for code review |
| `ocsf` | `scan.ocsf.jsonl` | One OCSF event per finding |
| `markdown` | `scan.md` | Markdown summary of the scan |
| `pdf` | `qureddy-HOST-PORT-TIME.pdf` for endpoints | Executive PDF report |
| `html` | `qureddy-HOST-PORT-TIME.html` for endpoints | Standalone HTML report |
| `csv` | `scan.csv` | 140-column CSV for ArcherySec's Prisma CSPM importer |

Repeat `--format` to collect once and write selected files from that result.
QuReddy writes each format once. Both `--format rich` and `--format rich4`
use the Rich4 renderer. A standalone `rich` report adds an alias warning
on stderr, including when `rich` is the command default. Use `--format rich4`
to skip the warning. Selecting both in file mode produces one `scan.rich.txt`.
HTML and PDF requested together use the same CBOM. The seven native scanners share the
Quantum Threat Exposure Report layout. Directory and image scans return
CycloneDX inventories directly. The score label identifies what
QuReddy assessed, such as a TLS session, SSH offers or a saved email.
An ungraded report retains the available evidence and recommended action.
Green text lists the TLS versions the server explicitly rejected. Partial
coverage stays neutral.

HTML and PDF use warm white by default (`--theme white`). Choose
`--theme black` with `--format html`, `--format pdf`, or both for a dark
page. In a mixed bundle, the theme applies only to those two documents.
Rich output, the CBOM, evidence IDs and QuScore stay the same.

```sh
qureddy scan tls badssl.com:443 --format html --format pdf --theme black
```

Endpoint documents use the scan's UTC completion time. For example,
`qureddy-breachsafe.io-443-2026-12-29T171717Z.pdf` identifies the HTTPS
endpoint and the scan completed on December 29 at 17:17:17 UTC.
IPv6 colons become underscores. Reports for domains without a port, files
and wallet accounts use `report.pdf` and `report.html`. Use `-o FILE` to
choose the exact name for a single report.

Scored TLS reports in Rich, Markdown, HTML and PDF show the selected
session, alternate probe or offer alongside the score breakdown. Highest
severity covers all findings. A hybrid session can coexist with an accepted
classical fallback. A provisional assessment shows a subtotal without a
letter grade. Add `-v` to Rich output to see each factor’s evidence ID.
In HTML and PDF, the score and signature tables show the CBOM evidence
IDs. Look up the same ID, such as `evidence/0016`, in `scan.cdx.json`.
A count such as `+4` means four additional handshakes used the same
signature algorithm. The executive reports omit the PEM text. The bundle
retains the public certificates in `certificate.pem` and `scan.cdx.json`.

| Destination | What QuReddy writes |
| --- | --- |
| No output option | One format goes to stdout, except HTML and PDF which use the file names above. Multiple formats go to files in the current directory. |
| `-o FILE` | One format with a custom file name. |
| `-o DIR` | Only the requested formats, using standard file names. For one format, create the directory first. For multiple formats, QuReddy can create it. |
| `--output-dir DIR` | Standard bundle, requested extras and a manifest with SHA-256 hashes. Use a fresh directory per run. |

Use either `-o` (`--output`) or `--output-dir`. Combining them exits 4.

[![With repeated format flags, QuReddy saves the requested files in the current directory or the directory named by -o. The output directory option adds the standard bundle and a manifest.](../diagrams/reference/report-destinations.svg)](../diagrams/reference/report-destinations.svg)

<details>
<summary>Choosing a destination for multiple formats</summary>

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

</details>

`--output-dir` writes `scan.json`, `scan.cdx.json`, `scan.jsonl`,
`scan.csv`, `scan.rich.txt`, `scan.md`, `cbom.md` and `manifest.json`.
When the evidence includes public certificate PEM data, the bundle also
contains `certificate.pem` and `evidence.csv`. Review certificates,
hostnames and local paths before sharing the [reports](../how-to/sample-output.md).

Request `--format nuclei`, `sarif`, `ocsf`, `html` or `pdf` to add those
files to a bundle. The [manifest](host-integration.md) covers the files
QuReddy wrote. Check the exit code and scan status separately.

TLS, SSH, IKE, certificate, DNS and email scans also accept these options.

| Option | Effect |
| --- | --- |
| `--compact` | Minifies JSON and CBOM. JSONL already contains one object per line. |
| `--deterministic` | Produces [repeatable CBOM bytes](cbom.md#13-reproducibility) for an unchanged result and formatting. New observations can change the digest. Native JSON retains the run ID and timestamps. |
| `--min-severity LEVEL` | Filters the standalone Rich findings table to `info`, `low`, `medium`, `high` or `critical` and above. A standard bundle keeps the full Rich report. |

The [Docker build](../how-to/docker.md#save-html-and-pdf-together) includes
the report tools. From a source checkout, run
[`just report-tools`](../../third_party/breachsafe-pdf/README.md#build-and-run)
to build the converter for that environment. QuReddy ignores copies of
`breachsafe-pdf` on PATH. PDF output needs WeasyPrint. Email PDF validation
also needs Poppler's `pdftotext`. If an old converter drops a number or the
assessment scope, QuReddy rejects the document before writing it.

### Nuclei and email exports

Import `scan.nuclei.jsonl` with **Nuclei Scan** and minimum severity **Info**
in a separate DefectDojo engagement. The native `scan.jsonl` includes
a summary the Nuclei parser does not expect. Nuclei preserves each
finding’s severity and puts its hash in `matcher-name` so DefectDojo
can distinguish runtimes and ports on the same host. Read
algorithms, versions and groups from `extracted-results`. Match evidence IDs
within one scan and finding hashes across runs. Live observations can change
evidence IDs between runs.

Email CSV leaves the port empty for a domain. Each finding carries its
subject’s score, so a message row and a DNS row can have different grades. Look for
`quscore_smtp_tls_points`, `quscore_peer_points`, `quscore_signature_points`
and `quscore_dkim_points` in `Description`. An absent contribution means
there was no measurement. A zero means the assessment awarded no points.
[Compare all nine recorded exports](../../tests/artifacts/README.md#2-compare-the-reports).

Email HTML and PDF display the primary grade when available and label
a separate DNS assessment in the recommendation. They list findings in
severity order. Use JSON for the underlying evidence and score factors.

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

### SARIF and OCSF fields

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

To verify an OCSF export, compare the event count with `summary.finding_count`
in the JSON report from the same run. Each finding produces one event.

## 11. Output streams

Multiple formats, HTML and PDF go to files. Other single formats use
standard output unless you select a file, directory or bundle.
Diagnostic logs and operator hints go to standard error.

For a single `json` or `cbom` report on stdout, the default logging
settings preserve one parseable document. A successful machine scan without explicit
verbosity leaves standard error empty. A typed scan failure can still
produce a structured report. Check the exit code before reading stdout.
A usage error may leave it empty.

Under shell-level `2>&1`, the default machine modes suppress the courtesy hint
so the merged stream remains parseable. Explicit `-v`, `-vv`, or `-vvv` logs
are diagnostics and must remain on a separate stream.

## 12. Exit codes

Exit `0` means the command succeeded. A failed signature, a silent IKE
target or an ungraded DNS snapshot can all produce this result. Read
`scan.status`, `summary.failure_category`, `coverage` and `findings`.

Live `scan dns` writes a report and exits `2` if every DNS response is
unusable. A live mail policy check does the same when only BIMI answers.
An unavailable inbox or failed SMTP connection can also cause exit `2`.
For local tool failures (`3`), usage errors (`4`) and internal or output
errors (`70`), see the [exit code reference](exit-codes.md#2-the-codes).

## 13. Environment variables

| Variable | Scope | Meaning |
| --- | --- | --- |
| `QUREDDY_EMAIL_DIR` | Email | Directory containing domain profiles and optional public keys |
| `QUREDDY_EMAIL_INBOX` | Email | MailHog or IMAPS URL for a dedicated inbox |
| `QUREDDY_EMAIL_USER` | Email | IMAPS login. Enter the app password at the terminal prompt. |
| `XDG_CONFIG_HOME` | DNS and email | Base directory for [resolver configuration](email-profiles.md#use-a-trusted-dns-validator), normally `~/.config` |
| `QUREDDY_OPENSSL` | TLS, capabilities and email | OpenSSL path when there is no explicit override. Wallet certificate checks try this path first. |
| `QUREDDY_LEGACY_OPENSSL` | TLS | Override discovery of the optional legacy OpenSSL helper |
| `QUREDDY_RUNTIME_DIR` | TLS | Set the managed runtime root, normally `~/.cache/qureddy` |
| `QUREDDY_THEIA` | Directory and image artifact scans | `cbomkit-theia` path used instead of the executable on `PATH` |
| `QUREDDY_ESPLORA_URL` | Bitcoin, Litecoin wallet | Replace the public Esplora indexer base URL |
| `QUREDDY_ETH_RPC` | Ethereum wallet | Replace the public Ethereum JSON-RPC endpoint |
| `QUREDDY_BLOCK_INTERNAL_TARGETS` | TLS, SSH, IKE and image | Set to `1` to reject internal IP literals and known metadata hostnames. Image scans also check the registry’s resolved addresses. |
| `NO_COLOR` | Rich output and logs | Any value disables ANSI color |

The [build provenance fields](json-schema.md#build-provenance) also read
`QUREDDY_DISTRIBUTION`, `QUREDDY_SOURCE_REVISION`, `QUREDDY_SOURCE_DIRTY`
and `QUREDDY_CONTAINER_DIGEST` when supplied.

For TLS, `--openssl` takes precedence over `QUREDDY_OPENSSL`. Without
either override, QuReddy checks [platform candidates](../../src/qureddy/scanners/tls/openssl_probe/resolver.py)
including executables on `PATH` and uses the first one that passes
capability checks. An unusable override fails without further discovery.

For the optional helper, `--skip-legacy-openssl` disables discovery.
Without an override, QuReddy checks packaged macOS helpers first, then
managed locations and finally native installations such as Homebrew.
[Offline certificates](#offline-certificates) use a separate default path.

## 14. Related documentation

- [Install and troubleshoot](../how-to/install.md)
- [Scan an IKE endpoint](../how-to/scan-ike.md)
- [Exit codes](exit-codes.md)
- [Failure categories](failure-categories.md)
- [JSON output](json-schema.md)
- [CBOM output](cbom.md)
