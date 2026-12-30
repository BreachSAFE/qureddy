<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Compare TLS and STARTTLS measurements

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Concepts](README.md)

After a PostgreSQL listener enabled hybrid key exchange, its
[recorded score rose by 85 points](#postgresql-score-comparison). A second
connection still succeeded with the classical group `X25519` alone.
To check whether every client must use a hybrid group, inspect the
fallback probe as well as the negotiated group.

## Contents

1. [PostgreSQL and SMTP on the wire](#postgresql-and-smtp-on-the-wire)
2. [Listener modes](#listener-modes)
3. [PostgreSQL score comparison](#postgresql-score-comparison)
4. [Negotiated group and accepted alternatives](#negotiated-group-and-accepted-alternatives)

## PostgreSQL and SMTP on the wire

Direct TLS starts with a ClientHello. PostgreSQL and SMTP exchange
protocol messages before the TLS handshake. For an upgrade,
specify both the service and its port. The default port for `scan tls`
remains 443 even with `--starttls`.

| Scan | First exchange | What the result establishes |
| --- | --- | --- |
| [PostgreSQL](../reference/starttls-profiles.md#32-postgresql-comparison) | The server answers [`SSLRequest`](https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-SSL) with `S` to allow TLS. | Which groups the database negotiates and which fallbacks it accepts. |
| [SMTP over STARTTLS](../reference/starttls-profiles.md#33-smtp-handshake) | The server advertises STARTTLS after EHLO and answers the upgrade request with [`220`](https://www.rfc-editor.org/rfc/rfc3207.html#section-4). | Which versions, groups and suites the mail server accepts across probes. |
| [Email submission](../../src/qureddy/scanners/email/submission.py) | For `HOST:587`, QuReddy requires STARTTLS and checks the certificate and hostname. | Whether one SMTP connection succeeded and what it negotiated. |

To try these examples, install QuReddy and replace the example hostnames
and ports with authorized listeners you can reach from your network.

```sh
qureddy scan tls db.example.org:5432 --starttls postgres
qureddy scan tls smtp.example.org:587 --starttls smtp
qureddy scan email smtp.example.org:587
```

The [TLS connection builder](../../src/qureddy/scanners/tls/connection.py)
passes the selected mode to OpenSSL. The [email scanner](../../src/qureddy/scanners/email/submission.py)
opens its own SMTP connection and starts TLS immediately for `HOST:465`.
An [explicit scheme](../reference/cli/smtp.md#smtp-server-targets)
overrides the port default. `smtp://` requires STARTTLS and `smtps://`
starts TLS immediately. If the upgrade fails, the report can contain a
finding without a negotiated cipher.

## Listener modes

The [14 upgrade modes](../reference/starttls-profiles.md#3-profile-catalog)
select the exchange before each TLS handshake.

| Service | Modes |
| --- | --- |
| **Databases** | `postgres`, `mysql` |
| **Mail and news** | `smtp`, `lmtp`, `imap`, `pop3`, `sieve`, `nntp` |
| **Messaging** | `xmpp`, `xmpp-server`, `irc` |
| **File transfer, directory and terminal services** | `ftp`, `ldap`, `telnet` |

The [two OpenSSL runtimes in Docker](legacy-openssl.md) provide
[179 candidate cipher suites](../../README.md#31-tls-and-legacy-cryptography).
The accepted list comes from successful handshakes. Check `dependencies[]`
for the runtimes used and `coverage[]` for gaps in the sweep.

## PostgreSQL score comparison

The [archived comparison](../reports/quscore-methods.md#8-archived-scoring) measured the
[same PostgreSQL listener](../reference/starttls-profiles.md#32-postgresql-comparison)
before and after enabling hybrid key exchange. The negotiated group changed from
`X25519` to `X25519MLKEM768`. That change accounted for all **85 additional
points**.

[![PostgreSQL QuScore rose from 710 (B) to 795 (A). The key exchange earned 125 points instead of 40. A separate probe confirmed that the listener still accepted X25519 alone.](../diagrams/architecture/postgres-quscore.svg)](../diagrams/architecture/postgres-quscore.svg)

Both runs used TLS 1.3, `TLS_AES_256_GCM_SHA384` and the same ML-DSA-87
certificate. In both runs the certificate factor references a
`tls.cert.signature` observation with `certificate_role = leaf`.
The ML-DSA-87 issuer signature earned 90 points each time.

The primary OpenSSL runtime recorded `not_offered` for TLS 1.0, 1.1 and 1.2.
Those three observations earned a [30-point bonus](../reports/quscore-methods.md#clean-legacy-bonus-max-30)
in both archived reports. The current method uses those checks for
[grade eligibility](legacy-openssl.md#coverage-and-limits) and awards no
bonus. The optional helper cannot perform PostgreSQL STARTTLS.

<details>
<summary>Check the point totals for both runs</summary>

| [TLS scoring factor](../reports/quscore-methods.md#tls-point-tables) | Before | After |
| --- | ---: | ---: |
| Negotiated group | `X25519` | `X25519MLKEM768` |
| Key exchange | 40 | 125 |
| Base + TLS version + cipher suite | 300 + 140 + 110 | 300 + 140 + 110 |
| Certificate | 90 | 90 |
| Clean legacy bonus | 30 | 30 |
| **QuScore** | **710 (B)** | **795 (A)** |

</details>

## Negotiated group and accepted alternatives

The second report separates [what the client negotiated from what the server accepted](../reports/quscore-methods.md#negotiated-paths-and-offers).

- **Negotiated level 3.** The handshake used a hybrid group whose ML-KEM-768
  component has [NIST category 3](../reports/quscore-methods.md#nist-categories-and-quscore).
- **Offered floor 0.** The server still accepted classical `X25519` alone. A policy
  requiring hybrid exchange on every connection would still need a change
  to the listener’s allowed groups.

In the [third run](../samples/tls/postgres-pure.cdx.json), the listener
allowed only ML-KEM-1024. Key exchange earned 180 points, 55 more
than the hybrid configuration. The archived result was **850 (A+)** with the bonus.
The [current TLS scale](../reports/quscore.md#2-how-do-i-read-my-grade) tops out at **820**.

[TLS flags](../reference/cli/tls.md) · [STARTTLS profiles](../reference/starttls-profiles.md) · [OpenSSL coverage](legacy-openssl.md)
