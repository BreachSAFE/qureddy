# Email evidence profiles

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

Use `qureddy scan email DOMAIN` to check published policy, collect one
original from a dedicated inbox or read saved evidence. Check the input
selection below before running the command on a networked host.

## Contents

1. [Choose the input](#choose-the-input)
2. [Live domain checks](#live-domain-checks)
3. [Use a trusted DNS validator](#use-a-trusted-dns-validator)
4. [Collect an original from a test inbox](#collect-an-original-from-a-test-inbox)
5. [Try the sample profiles](#try-the-sample-profiles)
6. [Select a domain or message](#select-a-domain-or-message)
7. [Interpret combined receipts](#interpret-combined-receipts)
8. [Review an Exchange export](#review-an-exchange-export)

## Choose the input

For a domain, `qureddy scan DOMAIN` is shorthand for `qureddy scan email DOMAIN`.
An [explicit SMTP endpoint](cli/smtp.md#smtp-server-targets) checks only the
named server and port. It bypasses the configured inbox and profile.

| Input after `scan email` | What QuReddy reads | Network access |
| --- | --- | --- |
| `FILE` or `DOMAIN FILE` | The named message or receipt, even if stdin is redirected | None |
| `-`, `DOMAIN -` or `DOMAIN` with a pipe or file on stdin | The original message on stdin. An empty pipe still selects this route. | None |
| `DOMAIN --inbox URL` | One matching original from the specified inbox | Inbox, signing keys and [live policy](#live-domain-checks) |
| `DOMAIN` with `QUREDDY_EMAIL_DIR` | One matching `.eml` or `.json` profile. A missing profile exits 4. | None |
| `DOMAIN` with only `QUREDDY_EMAIL_INBOX` configured | One matching original from that inbox | Inbox, signing keys and live policy |
| `DOMAIN` alone | Published policy and mail routes | DNS and applicable HTTPS requests |

An explicit `--inbox` overrides both environment settings. Use it with a
domain alone. Combining it with a file, pipe, `--dkim-key` or `--offline`
exits 4. For local inputs, `--offline` disables the profile directory,
including automatic key selection. Supply a file or stdin. A bare domain
alone with `--offline` exits 4.

Keep `QUREDDY_EMAIL_DIR` under administrator control. Anyone who can
supply a receipt can assert a delivery outcome.

## Live domain checks

For a live domain, QuReddy checks
[SPF](https://www.rfc-editor.org/rfc/rfc7208.html#section-3.3),
[DMARC](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10),
[MTA-STS](https://www.rfc-editor.org/rfc/rfc8461.html#section-3.1),
[TLS reporting](https://www.rfc-editor.org/rfc/rfc8460.html#section-3) and
[BIMI](https://datatracker.ietf.org/doc/html/draft-brand-indicators-for-message-identification-15#section-4.3)
TXT records. The CLI also queries MX and looks up SMTP TLSA records for
up to eight mail exchangers, including third-party hosts. The exact name
you supply remains the policy subject. DMARC can inherit a parent policy.
A shared submission hostname cannot identify an individual tenant.

The report excludes raw TXT data.
A DNS error leaves the affected policy unassessed. If every mail policy
and route lookup fails, a domain check still writes a report and exits 2,
even if BIMI was available. Plain DNS establishes no DNSSEC trust. A domain
check leaves the sending IP, SMTP session and mail server certificate
unassessed. The [policy QuScore](../quscore-methods.md#4-email) grades the
published controls. A combined inbox scan keeps this grade separate from
the message QuScore.

For an ordinary domain with a valid MTA-STS indicator and an applicable
mail route, QuReddy requests `https://mta-sts.<domain>/.well-known/mta-sts.txt`
on port 443. It requires a public address, verifies the HTTPS server
certificate and rejects redirects. Check **MTA-STS policy retrieval** in
coverage, then read the mode, lifetime and MX match for a validated policy.
The result describes the policy at retrieval time. Configured `.test`
zones use only the [loopback service](#configure-a-loopback-mail-zone).

Live domain and inbox checks query `default._bimi.<domain>`. If a logo is
advertised, QuReddy can resolve its hostname and request one public HTTPS
image on port 443. The logo host can see this request. Redirects, private
addresses and transfers over 64 KiB are excluded. QuReddy checks up to
32 KiB of expanded SVG or SVGZ without rendering the image. Reports include
the downloaded image digest and omit the URL and image bytes.

The [SVG Tiny PS draft](https://datatracker.ietf.org/doc/html/draft-svg-tiny-ps-abrotman-13#section-2)
defines the profile. An observed result covers supported static checks on
shapes and groups. Full grammar, rendered colors, authority documents and
mailbox display remain unverified. Missing branding carries no penalty.
BIMI cannot earn authentication points. Saved DNS receipts record publication
only and never trigger an image request.

DMARC monitoring (`p=none`) and test mode raise a medium warning. Aggregate
(`rua`) and failure (`ruf`) report destinations have separate authorization
findings when supplied. DKIM findings distinguish prohibited RSA-SHA1 and
RSA below 1024 bits from a 1024–2047-bit key below the
[RFC 8301 recommendation](https://www.rfc-editor.org/rfc/rfc8301.html#section-3.2).

## Use a trusted DNS validator

For live DNS and email policy checks, QuReddy starts one local Unbound
process per scan. It authenticates the loopback connection with a
temporary certificate and stops the process after collecting the records.
No system DNS settings change.

| `QUREDDY_DNS_MODE` | How QuReddy resolves names |
| --- | --- |
| `auto` (native default) | Use Unbound with the system's DNS servers when installed. Without Unbound, collect publication evidence through system DNS. |
| `recursive` (Docker default) | Unbound contacts public DNS authorities directly. Allow outbound UDP and TCP on port 53. |
| `forward` | Require Unbound and forward queries to the configured network DNS servers. The servers must pass DNSSEC signatures. |
| `system` | Use the system resolver directly. DNSSEC and DANE remain ungraded. |

**Private domains** require a resolver that can see your private zone.
Choose `forward` before starting Docker or configure a trusted validator.
Public recursion can disclose queried names outside your network.

```bash
docker run --rm docker.io/breachsafe/qureddy:latest scan dns cloudflare.com --format rich
docker run --rm -e QUREDDY_DNS_MODE=forward docker.io/breachsafe/qureddy:latest scan dns cloudflare.com --format rich
```

If your network strips signatures, use a validating resolver that has access
to the required records. QuReddy reports a provisional DNS score for partial coverage and keeps
the selected resolver after a failure. Saved inputs stay offline.

**Use an existing validator** to override the mode for ordinary domains.

If you run a trusted recursive resolver that validates DNSSEC and serves
DNS over TLS on `127.0.0.1`, create `~/.config/qureddy/dns-validator.json`.
When `XDG_CONFIG_HOME` is set, use `$XDG_CONFIG_HOME/qureddy/dns-validator.json`.
Include exactly these two fields.

```json
{"port":853,"validator_name":"resolver.example.com"}
```

Replace the port and name with your resolver's TLS port and certificate
identity. The certificate must be trusted by the runtime and have a matching
DNS subject alternative name. QuReddy always connects to `127.0.0.1`.

For ordinary domains, `scan dns` and `scan email` use this resolver for mail
DNS, including hosted MX routes and their SMTP TLSA records. Live inbox
checks also use it for DKIM and ARC keys. Errors never trigger a retry
through the system resolver. HTTPS requests and offline inputs are unchanged.
The [lab setup](#configure-a-loopback-mail-zone) uses a separate
`test-dns.json` for `.test` zones.

Check **Validating resolver** in coverage. The resolver validates the chain,
so **Local chain validation** stays `not_run`. See
[DNS evidence](../explanation/smtp-dane.md#reading-smtp-dane-coverage)
for the difference between a lookup result and a trusted mail route.

## Collect an original from a test inbox

Use a dedicated receiving inbox that gets mail from the domain you want to
check. A message must already have passed through the sending system. Use
the address in its `From` field to choose the domain. For mail from
`alerts@example.org` delivered to a test account at `receiver.example`, run

```sh
export QUREDDY_EMAIL_USER=audit@receiver.example
export QUREDDY_EMAIL_INBOX=imaps://imap.receiver.example:993
qureddy scan email example.org --format rich4 --vvv
```

QuReddy verifies the IMAPS server certificate before prompting for the
dedicated account's app password. It uses [read-only access](https://www.rfc-editor.org/rfc/rfc9051.html#section-6.3.3)
and [BODY.PEEK](https://www.rfc-editor.org/rfc/rfc9051.html#section-6.4.5).
The server must advertise IMAP4rev1 and permit LOGIN over verified TLS.
OAuth-only mailboxes require a different integration. Do not put credentials
in the URL or command line.

For a local MailHog inbox that already contains mail from `qureddy.test`,
use its HTTP API port. No SMTP connection or manual export is needed.

```sh
qureddy scan email qureddy.test --inbox http://127.0.0.1:8025 --format rich4 --vvv
```

IMAPS checks the latest 20 inbox entries. MailHog checks one page of up
to 20 sender matches and requires the envelope sender domain to match too.
The entire MailHog API response must fit within 8 MiB.
The scanner takes the newest usable original up to 4 MiB with the exact
author domain. No matching message or an unavailable inbox exits with
code 2 and leaves the previous output intact.

The report combines policy and route evidence with the original message.
QuReddy looks up public keys for up to eight distinct DKIM and ARC signing
owners from that message. See [RFC 6376 §6.1](https://www.rfc-editor.org/rfc/rfc6376.html#section-6.1).
The report excludes the body, app password, raw records and public key
bytes. A missing key, a revoked key and a temporary DNS error are separate
outcomes. The message QuScore cannot establish SMTP transport or grade
the whole domain. S/MIME and OpenPGP observations describe outer declarations.

### Configure a loopback mail zone

A DNS server must publish the signing key under
`<selector>._domainkey.<signing-domain>` for DKIM verification. If your
lab DNS server listens on `127.0.0.1:15553`, put this mapping in
`~/.config/qureddy/test-dns.json` or under `$XDG_CONFIG_HOME/qureddy/`
when that variable is set.

```json
{"qureddy.test": 15553}
```

For `scan email`, the most specific configured `.test` zone wins.
For `scan dns`, supply the exact configured apex. A live inbox check keeps
the DMARC walk and signing queries inside the selected zone and skips
external logo downloads.
At the apex, both email modes and `scan dns` ask for MX records and
up to eight in-zone SMTP TLSA owners. Null MX stops route collection.
A successful empty MX reply selects the domain itself as the implicit MX.

A numeric port selects the loopback resolver without a trust anchor.
For a signed zone, replace that number with an object containing `port`
and `dnskey`. Set `dnskey` to the public signing key's DNSKEY record data
(flags, protocol, algorithm and base64 key) from the zone administrator.
Only direct positive answers signed by that key can earn `secure`.
Check [coverage](../explanation/smtp-dane.md#reading-smtp-dane-coverage)
separately for delegation, negative answers and peer validation.

For delegated validation, use `validator_name` with the TLS port of a
**trusted validating resolver** on loopback. For example, a resolver on
port 853 might use the following certificate identity.

```json
{"qureddy.test": {"port": 853, "validator_name": "resolver.qureddy.test"}}
```

The name must match a DNS subject alternative name on a certificate trusted
by the runtime. The connection always goes to `127.0.0.1`. Configure exactly
one of `validator_name` or `dnskey` when enabling verification. An ordinary
plaintext DNS service on port 15553 cannot serve this TLS configuration.

Both [validator configurations](#use-a-trusted-dns-validator) reject failed
TLS checks and incomplete replies without a plaintext retry. TXT, CAA and
TLSA answers may include a complete chain of aliases within the selected
resolver's scope. The original policy or SMTP service name stays in evidence.
See [SMTP DANE coverage](../explanation/smtp-dane.md#reading-smtp-dane-coverage).

To check a running local HTTPS policy service, add the optional `sts_port`
to the same object. For example, a DNS server on port 15553 and a policy
server on port 8443 use this mapping.

```json
{"qureddy.test": {"port": 15553, "sts_port": 8443}}
```

For an applicable route and a valid indicator, the email collector connects
to `127.0.0.1` on the configured port. The server must present a certificate
trusted by the local runtime for the DNS name `mta-sts.qureddy.test`.
It must serve the policy at `/.well-known/mta-sts.txt` with HTTP 200.
QuReddy requires a single `Content-Type` of `text/plain` and ignores
parameters such as `charset=utf-8`. This applies the media type guidance in
[RFC 8461 §3.2](https://www.rfc-editor.org/rfc/rfc8461.html#section-3.2).
A certificate failure, redirect and invalid document have distinct finding
identities. Each retains only the 25 provisional DNS indicator points.
QuReddy rejects redirects and bodies over 64 KiB
([RFC 8461 §3.3](https://www.rfc-editor.org/rfc/rfc8461.html#section-3.3)).
This check records the policy at retrieval time. It keeps no persistent cache.
Omit `sts_port` when only DNS or MailHog is available.

A local timeout is a DNS error and never falls back to the system resolver.
To check policy alone, run `qureddy scan email qureddy.test --vvv` without
an inbox or profile configured.

## Try the sample profiles

Run these commands from a development checkout with the locked environment
installed. The sample domains contain controlled test records.

```sh
export QUREDDY_EMAIL_DIR="$PWD/tests/fixtures/email/profiles"
uv run --locked qureddy scan email qureddy.test
uv run --locked qureddy scan email sender.test --format json
uv run --locked qureddy scan email exchange.test -vvv
unset QUREDDY_EMAIL_DIR
```

| Saved profile | Scope | QuScore | Evidence |
| --- | --- | --- | --- |
| [qureddy.test](../../tests/fixtures/email/profiles/qureddy.test.json) | `policy` | **750 (A)** | SPF, DMARC, TLS reporting, an MTA-STS indicator and producer-reported secure SMTP TLSA records. |
| [sender.test](../../tests/fixtures/email/profiles/sender.test.json) | `provider` | **400 (F)** | A Microsoft receiver reported a DKIM pass (+100) and a DMARC failure. Its composite authentication result is separate. |
| [exchange.test](../../tests/fixtures/email/profiles/exchange.test.json) | `transport` | **Ungraded** | The server advertised STARTTLS. The saved log lacks a negotiated cipher, so the status is `insufficient`. |

The [policy breakdown](../how-to/scan/masterclass/email-security.md#4-check-published-policy)
shows why the MTA-STS indicator earned 25 points. The saved document
cannot establish its HTTPS origin. The SMTP TLSA records describe
publication. A certificate match requires a connection to the server.

To verify a signed message with a saved key, run
`bash scripts/test-email-profiles.sh`. The script requires Bash, uv and jq.

With local MailHog listening on SMTP port 1025 and HTTP port 8025, run
`sh scripts/test-email-mailhog.sh`. The test stores four tagged messages,
retrieves only their queue IDs and prints the results. It leaves the messages
in MailHog. A message alone cannot establish which SMTP transport was used.

## Select a domain or message

Store one lowercase `DOMAIN.json` or `DOMAIN.eml` per domain in
`QUREDDY_EMAIL_DIR`. A domain must match the message author or receipt.
Use `./NAME` to select a file whose name looks like a domain or mailbox.
A missing, ambiguous or mismatched profile exits with code 4.

For a standalone `.eml` with missing or ambiguous `From` or a NUL in the
headers, QuReddy reports the format problem under `email:message:<run_id>`.
The evidence retains the SHA-256 of the original bytes. The author and DKIM
result remain unknown. An expected domain, an explicit verification key or
piped input still requires a usable author.

A standalone `.eml` reports malformed DKIM headers. When valid and malformed
signatures appear together, both files and pipes preserve the valid signatures
at their original positions. A pipe with only malformed signatures exits 4.
QuReddy also reports physical header lines over 998 octets and binary
content indicators. Use an attachment scanner to assess file safety.

An MX answer containing only `0 .` declares that the domain accepts no
inbound mail under [RFC 7505 §3](https://www.rfc-editor.org/rfc/rfc7505.html#section-3).
Inbound DANE and MTA-STS checks then show as inapplicable. Sender policy
remains independent.

Save public DNS responses under `keys/SELECTOR._domainkey.SIGNER.txt` or
`.wire` inside the configured directory. Use the complete DNS response in
[the fixture format](../../tests/fixtures/email/delivery-key.txt). A key
must match its signing owner. Keep private keys out of this directory.

```sh
uv run --locked qureddy scan email tests/fixtures/email/delivery.eml \
  --offline --dkim-key tests/fixtures/email/delivery-key.txt
```

An explicit DKIM key takes precedence over automatic key selection.
If no supported signature matches the explicit key, QuReddy exits 4.
With no explicit key, a missing saved key leaves the signature unchecked.

[![For one supported signature, an unmatched explicit key causes exit 4. Automatic lookup needs an enabled profile and a matching key. Otherwise the signature stays unchecked.](../diagrams/scanners/offline-dkim-key.svg)](../diagrams/scanners/offline-dkim-key.svg)

<details>
<summary>How a saved DKIM key affects an offline message check</summary>

```mermaid
flowchart TD
    accTitle: How a saved DKIM key affects an offline message check
    accDescr: For one supported signature, an unmatched explicit key causes exit 4. Automatic lookup needs an enabled profile and a matching key. Otherwise the signature stays unchecked.
    Signature["One supported DKIM signature"]:::focus --> Key{"Explicit key?"}
    Key -->|Yes| Supplied{"Owner matches?"}
    Supplied -->|Yes| Verify["Verify the signature"]:::result
    Supplied -->|No| Error["Exit 4"]
    Key -->|No| Profile{"Profile enabled?"}
    Profile -->|Yes| Saved{"Matching saved key?"}
    Profile -->|No| Unknown["Signature unchecked"]
    Saved -->|Yes| Verify
    Saved -->|No| Unknown
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

For each ARC set, `evidence[].email.arc.signatures` lists the message signature
(`ams`) and seal (`seal`) with their instance, signing owner and declared
method. QuReddy checks the latest message signature and every seal using
RSA-SHA256 under [RFC 8617 §5.2](https://www.rfc-editor.org/rfc/rfc8617.html#section-5.2).
Earlier message signatures retain their declarations without a measured
key size. A passing chain does not establish trust in a forwarder or earn
DKIM points.

The ARC finding reports a single algorithm only when all declarations
agree. Its `key_size` requires matching sizes for all required keys.
The CBOM lists each recognized method once, even when DKIM uses the same
method. Use the delivery context to see which instances used it.

For S/MIME and OpenPGP, QuReddy flags a declared MD5 digest on a signed
message. This describes the outer MIME declaration. It does not prove that
the inner signature used MD5. QuReddy also summarizes the first 100
`Received` fields. A [registered TLS marker](https://www.rfc-editor.org/rfc/rfc3848.html#section-3)
is an unverified claim. An omitted marker cannot establish plaintext delivery.
Neither declaration earns SMTP or signature points.

## Interpret combined receipts

Use `local` for one delivery or `deliveries` for up to 64 deliveries with
distinct run IDs. JSON reports index individual assessments by context
evidence ID in `summary.delivery_scores`. The primary assessment prefers
measured deliveries over provider and policy results. Within a group it
prioritizes adverse outcomes. Read `summary.quscore.scope` to identify
the subject of the displayed grade.

Keep the entire index when storing a multi-delivery report. QuReddy
recalculates each score from its linked evidence on replay. A missing,
partial or inconsistent index causes validation to fail. Each delivery
also needs a distinct asset. To recover, regenerate the report from the
original deliveries. When a single delivery supplies the primary grade,
QuReddy omits the index. When policy or provider evidence takes precedence,
the index retains the individual delivery assessment.

A DKIM finding can reference both a message signature and the domain's
shared TXT lookup. The selector and signing domain determine the
[key owner](https://www.rfc-editor.org/rfc/rfc6376#section-3.6.2.1).
The grade stays with the message.

- Use `domain` and `dns` for a timestamped snapshot of TXT, MX or TLSA data.
  Use `sts_policy` for a saved MTA-STS document. It can show a mismatch
  but cannot prove the document's HTTPS origin or freshness.
  Record retrieval errors separately from negative answers.
- Use `postmaster` or `postmaster_v2` for saved Google Postmaster data.
  A Gmail address cannot grant access to [Postmaster reports](https://support.google.com/mail/answer/9981691?hl=en).
- Use `exchange` in place of `local` or `deliveries` for one sanitized record.
  The `microsoft365` and `exchange-online` kinds accept a [receiver result](https://learn.microsoft.com/en-us/defender-office-365/message-headers-eop-mdo).
  The `exchange-server` kind accepts a single supported [SMTP protocol log](https://learn.microsoft.com/en-us/exchange/mail-flow/connectors/protocol-logging).
  Set `trusted` only after establishing the exporting receiver's identity.
  A header in an arbitrary message cannot supply that assurance.

## Review an Exchange export

For Microsoft 365 or Exchange Online, supply one sanitized
`Authentication-Results` field value in the JSON envelope. Record the
receiver, timestamp, author domain and message digest. Check the receiver
against your [trust boundary](https://www.rfc-editor.org/rfc/rfc8601.html#section-1.2)
before accepting its claims. In the sample, Microsoft reports a passing
DKIM signature for `signer.test` and a DMARC failure for `sender.test`.
The composite pass and reason 103 leave that failure intact. QuReddy has
no local DKIM verification for this export.

For Exchange Server, select one SMTP Send or Receive session from a
nine-column protocol log. Check its preamble against the
[supported Exchange layouts](../../src/qureddy/scanners/email/exchange_log.py).
Retain the preamble, direction, timestamps, endpoint pairs and sequence
numbers. Remove addresses identifying mailboxes, message content and
credentials. The parser rejects older layouts,
interleaved sessions and duplicate sequence numbers. An advertised STARTTLS
capability leaves the outcome unknown. A recorded successful negotiation
can establish a TLS version even if the cipher and key exchange remain unknown.
