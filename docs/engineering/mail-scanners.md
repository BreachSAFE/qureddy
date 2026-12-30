<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# DNS and email scanner implementation

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Engineering](README.md)

The [saved delivery](../../tests/artifacts/reports/delivery.json) earns
375 points for SMTP transport and 50 for the signed message. To explain
why both count, follow the two observations through
[delivery scoring](#delivery-and-policy-scores). For a domain with no
message, start with [source selection](#email-routing-and-score-scopes).

## Contents

1. [DNSSEC and DANE](#dnssec-and-dane)
2. [DNS score eligibility](#dns-score-eligibility)
3. [Email routing and score scopes](#email-routing-and-score-scopes)
4. [Saved input](#saved-input)
5. [SMTP sessions](#smtp-sessions)
6. [Delivery and policy scores](#delivery-and-policy-scores)
7. [Finding rows](#finding-rows)
8. [Changes to finding identity](#changes-to-finding-identity)

## DNSSEC and DANE

[`mail_records`](../../src/qureddy/scanners/common/dns_routes.py) collects
direct policy TXT records, CAA, MX and up to eight SMTP TLSA questions.
[`dns_evidence`](../../src/qureddy/scanners/common/dns_evidence.py) retains
the question, response state and derived facts while excluding raw TXT values.

- The [Unbound adapter](../../src/qureddy/scanners/common/dns_unbound.py)
  forwards queries through network DNS servers on native installs and uses
  public recursion in Docker. Direct system DNS leaves trust indeterminate.
  A configured test zone
  can [verify a direct positive answer](../../src/qureddy/scanners/common/dns_verify.py)
  against a pinned DNSKEY.
- A [configured validator](../../src/qureddy/scanners/common/dns_validator.py)
  uses authenticated DNS over TLS. [`_trust`](../../src/qureddy/scanners/common/dns_query.py)
  accepts the AD bit on a complete, matching reply. If AD is clear, `insecure`
  requires proof of unsigned delegation or NSEC3 Opt-Out. Local chain
  validation remains `not_run`.

Standalone DNS inventory follows the mail policy questions. The
[collector](../../src/qureddy/scanners/common/dns_inventory.py) extracts
key and signature fingerprints into [typed observations](../../src/qureddy/core/dns_inventory.py).
The [asset model](../../src/qureddy/core/dns_assets.py) compares parent and
child digests and identifies cryptographic material. DNS and email share
[finding grouping](../../src/qureddy/scanners/common/dns_crypto_findings.py)
and [CBOM projection](../../src/qureddy/output/cbom_dns.py).

## DNS score eligibility

[`assess_dns`](../../src/qureddy/core/dns_score.py) requires measurable SPF,
DMARC, MTA-STS indicator, TLS-RPT, CAA, DNSSEC and DANE controls for a letter grade.
Partial results retain their earned score against the full 600-unit budget.
Full DANE credit requires secure MX selection and usable authenticated TLSA
records at `_25._tcp.<mx>` for every selected route. Missing routes leave a
gap. Null MX makes SMTP DANE inapplicable. Publication alone cannot establish
a certificate match with an SMTP peer.

A [snapshot import](../explanation/dns-evidence.md) can succeed even if
every saved lookup failed. Saved claims cannot earn DNSSEC or DANE credit.

## Email routing and score scopes

[`_import_input`](../../src/qureddy/cli/email.py) selects a source for the
[email report builder](../../src/qureddy/scanners/email/report.py). For a bare domain with live checks
enabled, QuReddy checks an explicit inbox first, then the configured local
directory, then the configured inbox. With no source it checks publisher policy.
If a local profile is configured, [a missing or ambiguous domain file](../../src/qureddy/scanners/email/profile.py)
stops the scan before it contacts an inbox or checks publisher policy.

[![Bare domain source order. An explicit inbox takes priority, then a local directory, then a configured inbox. Without a configured source QuReddy checks publisher policy.](../diagrams/scanners/email-source-selection.svg)](../diagrams/scanners/email-source-selection.svg)

`--inbox` selects [MailHog or IMAPS](../../src/qureddy/scanners/email/inbox.py).
`QUREDDY_EMAIL_DIR` and `QUREDDY_EMAIL_INBOX` supply the [configured sources](../reference/email-profiles.md).
[Publisher checks](../../src/qureddy/scanners/email/publisher.py) can add
HTTPS evidence for MTA-STS and BIMI without opening SMTP. Inbox checks
also support [DKIM and ARC key lookups](../../src/qureddy/scanners/email/signing_dns.py).

## Saved input

A file or pipe bypasses bare-domain routing. Stdin and `.eml` supply original
messages. A named JSON file can supply a verifier receipt. `--offline` requires
explicit local input and bypasses configured sources. A saved `--dkim-key`
allows local signature verification.

## SMTP sessions

[`connect_smtp`](../../src/qureddy/scanners/email/submission.py) uses
implicit TLS for `HOST:465` and STARTTLS for other bare ports. An explicit
`smtp://` (STARTTLS) or `smtps://` (implicit TLS) overrides the port rule.
The client verifies the peer and sends EHLO after TLS. It collects the
session and leaf from that connection. If leaf parsing fails, the peer
check can still pass. Inspect [SMTP peer certificate coverage](../reference/cli/smtp.md#smtp-outcomes)
before reporting an issuer algorithm. The client never logs in, sends
mail or retries in plaintext.

## Delivery and policy scores

[`delivery_scope`](../../src/qureddy/core/email_scope.py) can assess a
`message` or `transport` separately. Complete SMTP measurements plus a
message digest establish `delivery` scope. DKIM signatures must match the
asset, digest and author domain. Receiver or Postmaster evidence can support
a `provider` score. Published DNS controls have `policy` scope.
[`email_scores`](../../src/qureddy/core/email_score.py) keeps companion
publisher and delivery scores when needed.

For the saved delivery, use `jq` from the repository root to group the six
score factors by the observations that support them.

```sh
jq -r '
  INDEX(.evidence[]; .id) as $records
  | .summary.quscore.factors | group_by(.source)[]
  | [$records[.[0].source].evidence_type, length, (map(.points) | add)]
  | @tsv' tests/artifacts/reports/delivery.json
```

| Observation | Factors | Points |
| --- | --- | ---: |
| `email.dkim.signature` | Signing algorithm, author match and body coverage | 50 |
| `tls.negotiation` | Key exchange, protocol and cipher | 375 |

The 300 base points bring the total to **725 (B)**. To investigate
missing signature credit, compare `asset_id` and `email.message_sha256`
on both records. The signature’s `email.from_domain` must match the
delivery’s `email.author_domain`. A digest alone cannot transfer a
signature result between delivery assets.

## Finding rows

For a finding row, [`quscore_metadata_for`](../../src/qureddy/core/models.py)
calls `quscore_for(finding)`. It selects the relevant subject. A DNS
resolver failure in an email report carries no email grade, even when
the publisher policy earned one. Copying `summary.quscore` into every
[CSV row](../../src/qureddy/output/csv_prisma.py) would misattribute that score.

## Changes to finding identity

For a [recorded SMTP session](../../tests/test_email_smtp_identity.py),
`email.smtp.session` is the rule. The finding type distinguishes encryption,
plaintext, unavailable STARTTLS, a failed upgrade and an unknown outcome.
Peer verification also contributes to the hash. A delivery without a session
keeps the `email.delivery` identity. For [Postmaster reports](../../tests/test_email_postmaster_exports.py),
a changed compliance outcome or reason code changes the hash. Daily rate
samples and measurement dates alone leave that conclusion unchanged.

[DNS checks](dns-verification.md) · [Domain evidence](../explanation/dns-evidence.md) · [Email profile reference](../reference/email-profiles.md)
