<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Environment variables

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

Set paths and providers in the environment of the process that runs QuReddy. The tables group settings by the commands that read them.

## Contents

1. [Mail and DNS settings](#mail-and-dns-settings)
2. [OpenSSL selection](#openssl-selection)
3. [Provider and artifact settings](#provider-and-artifact-settings)
4. [Presentation and provenance](#presentation-and-provenance)

## Mail and DNS settings

| Variable | Purpose |
| --- | --- |
| `QUREDDY_EMAIL_DIR` | Directory of [domain profiles](../email-profiles.md#choose-the-input) and optional public keys |
| `QUREDDY_EMAIL_INBOX` | Dedicated MailHog or IMAPS inbox URL |
| `QUREDDY_EMAIL_USER` | IMAPS login. Enter the app password at the terminal prompt. |
| `QUREDDY_DNS_MODE` | [Resolver mode](../email-profiles.md#use-a-trusted-dns-validator) for live DNS and email checks. Choose `auto`, `recursive`, `forward` or `system`. |
| `XDG_CONFIG_HOME` | Base for `qureddy/dns-validator.json` and `qureddy/test-dns.json`. Defaults to the user's `.config` directory. |

## OpenSSL selection

| Variable | Purpose |
| --- | --- |
| `QUREDDY_OPENSSL` | Required executable path for native IKE. Also selects OpenSSL for TLS, offline certificates, capabilities and email. Wallet certificate checks try it first. |
| `QUREDDY_LEGACY_OPENSSL` | Set the absolute path to the optional TLS helper. `--legacy PATH` overrides this value. |
| `QUREDDY_RUNTIME_DIR` | Managed TLS runtime root, normally `$HOME/.cache/qureddy` |

For TLS, `--openssl` precedes `QUREDDY_OPENSSL`. An unusable override
stops discovery. With neither set, QuReddy checks
[platform candidates](../../../src/qureddy/scanners/tls/openssl_probe/resolver.py)
including `PATH` and uses the first executable that passes the checks.
[Offline certificates](cert.md#certificate-options) use the same override order.
With neither set, the scanner reads `/opt/openssl/bin/openssl` directly.

[Native IKE](ike.md#ike-options) requires an absolute path in `QUREDDY_OPENSSL`.
QuReddy checks the executable and any linked library version it reports before
contacting the gateway. Missing configuration, LibreSSL or an unsupported
version stops the scan with exit code `3` and zero attempts. The Docker image
sets this variable. Offline session files require no local OpenSSL installation.

`--skip-legacy-openssl` disables helper discovery. Otherwise, absent an
override, QuReddy checks packaged macOS helpers, managed locations and
then native installations such as Homebrew.

## Provider and artifact settings

| Variable | Purpose |
| --- | --- |
| `QUREDDY_THEIA` | Path to `cbomkit-theia` for directory and image scans |
| `QUREDDY_ESPLORA_URL` | Bitcoin and Litecoin indexer base URL |
| `QUREDDY_ETH_RPC` | Ethereum JSON-RPC endpoint |
| `QUREDDY_BLOCK_INTERNAL_TARGETS` | Set to `1` to reject internal IP literals and known metadata hostnames in TLS, SSH, IKE and image scans. Image scans also check resolved registry addresses. |

## Presentation and provenance

`NO_COLOR` disables ANSI color in Rich output and logs.
[Build provenance](../json-schema.md#build-provenance) reads
`QUREDDY_DISTRIBUTION`, `QUREDDY_SOURCE_REVISION`, `QUREDDY_SOURCE_DIRTY`
and `QUREDDY_CONTAINER_DIGEST` when supplied.

[Check local capabilities](capabilities.md) · [Mail profiles](../email-profiles.md) · [Wallet providers](wallet.md#provider-access)
