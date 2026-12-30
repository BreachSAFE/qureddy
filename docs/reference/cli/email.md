<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# `qureddy scan email`

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

```text
qureddy scan email [OPTIONS] TARGET [FILE]
```

The default report is `rich4`. See [email input flags](#dns-and-email-options)
and [shared scan options](../cli.md#shared-scan-options). The subject determines
which [email assessment](../../reports/quscore-methods.md#4-email) applies.

## Contents

1. [Choose the mail check](#choose-the-mail-check)
2. [DNS and email options](#dns-and-email-options)
3. [Email shortcuts](#email-shortcuts)
4. [Email input priority](#email-input-priority)
5. [Live domain policy](#live-domain-policy)
6. [Inbox collection](#inbox-collection)

## Choose the mail check

| Question | Example | Network activity |
| --- | --- | --- |
| Which controls does the domain publish? | `qureddy scan dns example.org` | Mail DNS only |
| Which policy applies to the domain? | `qureddy scan email example.org` | DNS and applicable HTTPS requests when [input selection](#email-input-priority) reaches live policy |
| Does the server complete verified SMTP TLS? | `qureddy scan email smtp.example.org:587` | One specified SMTP server |
| Which TLS options does it accept after STARTTLS? | `qureddy scan tls smtp.example.org:587 --starttls smtp` | TLS probes against that listener |
| What did the sender sign? | `qureddy scan email ./message.eml --offline` | Local file only |

A bare domain after `scan` selects email. Spell out `scan dns` for direct
publications. Both domain checks leave SMTP transport untested.

[SMTP server syntax](smtp.md#smtp-server-targets) · [Saved messages and receipts](saved-email.md#saved-email-evidence) · [Domain DNS](dns.md)

## DNS and email options

| Option | Applies to | Effect |
| --- | --- | --- |
| `--offline` | DNS and email | Require explicit saved input. Email also accepts stdin and disables profiles and automatic key selection. |
| `--evidence FILE` | Email | Supply a file or `-` in place of the second positional argument |
| `--dkim-key FILE` | Email | Check matching signatures against a [saved TXT response](saved-email.md#saved-dkim-keys) |
| `--inbox URL` | Email | Retrieve one original from a [dedicated inbox](#inbox-collection). Requires a domain alone. |

## Email shortcuts

`qureddy --email TARGET` forwards to `qureddy scan email TARGET`.
A domain, web origin or `.eml` name immediately after `qureddy scan`
also selects email. Use the full command for a server, mailbox, JSON
receipt or stdin.

## Email input priority

| Input | Selected source |
| --- | --- |
| [Server and port](smtp.md#smtp-server-targets) | One SMTP connection. Use the endpoint alone. |
| `FILE`, `DOMAIN FILE` or `DOMAIN --evidence FILE` | The named file, even with redirected stdin |
| `-`, `DOMAIN -` or a domain with redirected stdin | An original message on stdin. An empty pipe still selects stdin. |
| `DOMAIN --inbox URL` | The specified inbox, ahead of both environment settings |
| Bare domain with `QUREDDY_EMAIL_DIR` | Matching local profile. A missing profile exits `4`. |
| Bare domain with only `QUREDDY_EMAIL_INBOX` | Configured inbox |
| Bare domain in a terminal with both settings unset | Live policy and mail routes |

Use `--offline` with a file or stdin to bypass both environment settings.
An explicit `--dkim-key` remains available. Treat saved receipts and
[profile directories](../email-profiles.md#choose-the-input) as trusted inputs.
A receipt can assert a delivery outcome.

## Live domain policy

```sh
qureddy scan email example.org --format rich -vvv
```

The [live domain check](../email-profiles.md#live-domain-checks) looks up
mail records, evaluates DMARC inheritance and checks BIMI. It can fetch an
MTA-STS policy or BIMI logo over HTTPS. Use [`scan dns`](dns.md#mail-domain-dns)
when the task is limited to DNS.

## Inbox collection

[Configure a dedicated inbox](../email-profiles.md#collect-an-original-from-a-test-inbox)
that already contains a matching original. The following example uses the
HTTP API of a local MailHog instance.

```sh
qureddy scan email qureddy.test --inbox http://127.0.0.1:8025 -vvv
```

Inbox collection adds message, signing key and live policy checks.
Combining `--inbox` with a file, pipe, `--offline` or `--dkim-key` exits `4`.

[Policy and signatures](../../concepts/email-policy.md) · [Mail profiles](../email-profiles.md)
