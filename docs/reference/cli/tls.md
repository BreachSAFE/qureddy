<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# `qureddy scan tls`

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

```text
qureddy scan tls [OPTIONS] TARGET
```

## Contents

1. [Target syntax](#target-syntax)
2. [Server name and port](#server-name-and-port)
3. [STARTTLS](#starttls)
4. [OpenSSL and timeouts](#openssl-and-timeouts)
5. [Select OpenSSL in PowerShell](#select-openssl-in-powershell)
6. [TLS retries](#tls-retries)
7. [TLS assessment](#tls-assessment)

## Target syntax

Use brackets around IPv6 addresses with a port. Omit credentials, paths, query strings and fragments.

| Accepted forms | Examples |
| --- | --- |
| Host or IP, TCP 443 by default | `example.org`, `example.org:8443`, `[2001:db8::1]:443` |
| `tls://`, `https://` | `tls://example.org`, `https://example.org:8443` |

## Server name and port

Use a [TLS target](#target-syntax) with an optional port (default 443). The target
hostname supplies Server Name Indication. Use `--sni NAME` to select a
virtual host when connecting to an IP address.

```sh
qureddy scan tls https://www.example.org:8443 --format json
qureddy scan tls 192.0.2.10:443 --sni www.example.org
```

## STARTTLS

`--starttls MODE` selects the application protocol for the upgrade.
**Supply the listener's port.** The default stays 443 even with a mode.
Use direct TLS for an implicit TLS listener.

```sh
qureddy scan tls smtp.example.org:587 --starttls smtp
qureddy scan tls smtp.example.org:465
qureddy scan tls db.example.org:5432 --starttls postgres
```

The [profile catalog](../starttls-profiles.md#3-profile-catalog) covers
`smtp`, `pop3`, `imap`, `ftp`, `xmpp`, `xmpp-server`, `telnet`, `irc`,
`mysql`, `postgres`, `lmtp`, `nntp`, `sieve` and `ldap`.

## OpenSSL and timeouts

| Option | Default | Effect |
| --- | --- | --- |
| `--openssl PATH` | [Automatic](environment.md#openssl-selection) | Select the primary OpenSSL executable |
| `--legacy PATH` | `QUREDDY_LEGACY_OPENSSL`, then discovery | Give the absolute path to OpenSSL 1.0.2u. An unusable explicit helper exits `3`. |
| `--skip-legacy-openssl` | Off | Skip the [optional helper](../../concepts/legacy-openssl.md). The primary runtime still runs its own probes. |
| `--timeout SECONDS` | `30` | Allow 1 to 300 seconds for **each** capability check, handshake, legacy probe or certificate operation |

Total runtime can exceed the timeout. Use [coverage](../json-schema.md#51-coverage-receipts)
to identify skipped or incomplete checks.

### Select OpenSSL in PowerShell

Each flag overrides one [environment variable](environment.md#openssl-selection)
for the current scan. You can override either path independently.

| Runtime | First choice | Second choice | With neither set |
| --- | --- | --- | --- |
| Primary | `--openssl` | `QUREDDY_OPENSSL` | Discover a supported OpenSSL 3.5 executable |
| Compatibility | `--legacy` | `QUREDDY_LEGACY_OPENSSL` | Look for the optional OpenSSL 1.0.2u helper |

Enter absolute executable paths, including the file name. Quoting each
variable keeps paths containing spaces together. Read `dependencies` to see
which executables QuReddy used.

```powershell
$target = Read-Host 'TLS host and port'
$modern = Read-Host 'Path to OpenSSL 3.5'
$legacy = Read-Host 'Path to OpenSSL 1.0.2u'
$scan = qureddy scan tls $target --openssl "$modern" --legacy "$legacy" --format json | ConvertFrom-Json
$scan.dependencies | Select-Object name, version, path, failure_category
```

An unusable primary path stops the scan with exit code `3`. A missing helper
configured through `QUREDDY_LEGACY_OPENSSL` leaves the primary scan running
and records `local_openssl_missing` for `openssl-legacy`. Use `--legacy` when
the scan must include the helper. Combining it with `--skip-legacy-openssl`
exits with code `4`.

## TLS retries

| Option | Default | Accepted values |
| --- | --- | --- |
| `--retry-on CATEGORY[,CATEGORY...]` | Unset | `middlebox_or_mtu_failure`, `parse_no_group`, `target_connect_failed`, `tls_handshake_failed` |
| `--retries COUNT` | `0` | 0 to 3 additional attempts. Positive values require `--retry-on`. |
| `--retry-delay SECONDS` | `1.0` | 0 to 10 seconds, including fractional values |

```sh
qureddy scan tls www.example.org --retry-on target_connect_failed --retries 1 --retry-delay 0.5
```

## TLS assessment

Read `summary.quscore.scope` for the selected session, probe or offer.
A measured protocol and accepted cipher suite support a transport subtotal.
An ambiguous or missing endpoint leaf can leave that subtotal provisional.
Follow [the factors](../../reports/quscore-methods.md#scoring-pillars) to their evidence
IDs. Highest severity covers all findings, including accepted alternatives
outside the selected session.

[Shared options](../cli.md#shared-scan-options) · [TLS walkthrough](../../scans/tls.md) · [STARTTLS profiles](../starttls-profiles.md) · [Output formats](output.md)
