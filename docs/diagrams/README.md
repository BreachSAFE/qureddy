<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy diagrams

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Follow a scan from its input to a report. Each link opens the full-size SVG.

## Contents

1. [Architecture](#architecture)
2. [Scanners](#scanners)
3. [Reporting](#reporting)

## Architecture

- [From inputs to consumers](architecture/qureddy-architecture.svg)
- [Nine commands and their outputs](architecture/scan-routes.svg)
- [Assets, observations and findings in ScanResult](architecture/scan-result.svg)

## Scanners

- [Harvest now, decrypt later](scanners/harvest-now-decrypt-later.svg)
- [SSH offers and IKE replies](scanners/ssh-ike.svg)
- [Certificate and wallet identities](scanners/cert-wallet.svg)
- [DNS and email evidence](scanners/dns-email.svg)
- [Directory and image inventories](scanners/artifact-inventories.svg)

## Reporting

- [How QuReddy builds reports](reporting/qureddy-report-flow.svg)
- [Report files and document conversion](reporting/report-outputs.svg)
- [From a TLS handshake to a report](reporting/tls-scan-reports.svg)
- [BadSSL evidence](reporting/badssl-evidence.svg)
- [Rule guidance and references](reporting/badssl-registry.svg)
