<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# `qureddy capabilities`

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

```text
qureddy capabilities [OPTIONS]
```

Inspect the local executable before interpreting a remote scan. QuReddy
runs OpenSSL locally without contacting a target.

## Contents

1. [Options](#options)
2. [Capability results](#capability-results)

## Options

| Option | Default | Effect |
| --- | --- | --- |
| `--format text` or `--format json` | `text` | Select terminal output or `qureddy.capabilities.v1` |
| `--openssl PATH` | [Automatic](environment.md#openssl-selection) | Select the executable to inspect |
| `--timeout SECONDS` | `30` | Allow 1 to 300 seconds per local command |

## Capability results

```sh
qureddy capabilities --format json
```

| Field | What to check |
| --- | --- |
| `target_free`, `qureddy` | `true` and the local tool's name, version and source URL |
| `openssl.path`, `openssl.version` | The executable and banner actually inspected |
| `scanner.kex_groups` | TLS 1.3 groups from `list -tls1_3 -tls-groups` |
| `scanner.signature_algorithms` | Schemes from `list -tls-signature-algorithms` |
| `openssl.supports_tls13_groups`, `openssl.supports_x25519mlkem768` | A completed check reports a Boolean. Omission means group inspection did not run. |

On failure, exit `3` corresponds to `status: failed` and null inventories.
Inspect `openssl.failure_category` when present. Local support alone leaves
the peer's capabilities unknown.

[OpenSSL selection](environment.md#openssl-selection) · [TLS options](tls.md#openssl-and-timeouts)
