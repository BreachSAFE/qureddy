<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# SMTP server checks

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

Use `qureddy scan email HOST:PORT` for a single SMTP connection. For a survey of the TLS options a server accepts, use [`scan tls --starttls smtp`](tls.md#starttls).

## Contents

1. [SMTP server targets](#smtp-server-targets)
2. [SMTP outcomes](#smtp-outcomes)

## SMTP server targets

| Target | TLS mode | Port |
| --- | --- | --- |
| `HOST:PORT` | Implicit TLS on 465, required STARTTLS elsewhere | Required |
| `smtp://HOST[:PORT]` | Required STARTTLS | Default 587 |
| `smtps://HOST[:PORT]` | Implicit TLS | Default 465 |

The scheme controls the mode even with an explicit port. Use a hostname,
IPv4 address or bracketed IPv6 address. A bare hostname follows
[email input priority](email.md#email-input-priority).

```sh
qureddy scan email smtp.example.org:587
qureddy scan email smtp://smtp.example.org
qureddy scan email smtps://smtp.example.org
qureddy scan email '[2001:db8::25]:465'
```

QuReddy checks the chain and the supplied name or IP on that single
connection. It stops before authentication or sending mail. It skips MX
discovery and rejects a plaintext fallback. Combining an endpoint with
a file, pipe, `--evidence`, `--inbox`, `--offline` or `--dkim-key` exits `4`.

## SMTP outcomes

| Result | Exit | Inspect in `scan.json` |
| --- | ---: | --- |
| Verified TLS | 0 | `summary.quscore.peer_validation` is `pass`. Check `SMTP peer certificate` coverage for leaf inventory. |
| EHLO lacks required STARTTLS | 2 | `adverse`, `starttls_unavailable` |
| Trust or identity check failed | 2 | `adverse`, peer validation `fail` |
| Connection failed or advertised upgrade rejected | 2 | `insufficient` and `summary.failure_category` |

The transport grade covers one connection. Both `adverse` and
`insufficient` leave its score and rating null. An unavailable OpenSSL
parser can leave the issuer signature `unreported` even after successful
[peer verification](../../how-to/scan/masterclass/email-security.md#check-a-live-smtp-connection).

[Email input selection](email.md) · [MX routes and DANE](../../explanation/smtp-dane.md)
