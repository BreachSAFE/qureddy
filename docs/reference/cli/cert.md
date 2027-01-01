<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# `qureddy scan cert`

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Reference](../README.md) › [CLI](../cli.md)

```text
qureddy scan cert [OPTIONS] PATH
```

## Contents

1. [Offline certificates](#offline-certificates)
2. [Certificate options](#certificate-options)
3. [Certificate results](#certificate-results)

## Offline certificates

Use one DER certificate or a PEM file of public certificate blocks.
The file limit is 10 MiB. A named file can have any suffix. A directory
scan recursively includes extensionless files and `.pem`, `.crt`, `.cer`,
`.der` and `.cert` files. Reports expose local paths.

## Certificate options

| Option | Default | Effect |
| --- | --- | --- |
| `--openssl PATH` | `QUREDDY_OPENSSL`, then `/opt/openssl/bin/openssl` | Select an absolute executable path for this scan. |
| `--timeout SECONDS` | `30` | Allow 1 to 300 seconds per local OpenSSL operation |

The [shared options](../cli.md#shared-scan-options) apply. An invalid override
stops the scan with exit code `3`. Certificate scans skip `PATH` discovery.
From a checkout with `jq`, select OpenSSL once for the current shell.

```sh
QUREDDY_OPENSSL=$(qureddy capabilities --format json | jq -er '.openssl.path')
export QUREDDY_OPENSSL
qureddy scan cert tests/fixtures/certs/self_signed.pem --format json
```

## Certificate results

The sample's key usage leaves its assessment `insufficient`.
Inspect `summary.quscore_reason` for the reason.

[One certificate](../../reports/quscore-methods.md#5-offline-certificates) can earn a grade
for its subject key, issuer signature, usage and validity. Directories and
multi-certificate files yield inventories. Trust-path validation falls
outside this check. A missing path exits `4`, an unusable OpenSSL exits
`3` and a scan with zero readable certificates exits `2`.

[Shared options](../cli.md#shared-scan-options) · [Certificate and TLS results](../../reports/sample-output.md#5-compare-certificate-and-tls-results) · [Output formats](output.md)
