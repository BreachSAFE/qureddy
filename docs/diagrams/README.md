<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy diagrams

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Browse the [54 illustrated guides](guides.md) for commands, scoring and examples.
The maps below trace a scan through the application and into a report.

## Contents

1. [Architecture](#architecture)
2. [Scanners](#scanners)
3. [Reporting](#reporting)

## Architecture

- [Scanner and service map](architecture/scanner-service-map.svg)
- [PostgreSQL QuScore before and after hybrid key exchange](architecture/postgres-quscore.svg)
- [DNS control weights and eligibility for QuScore](architecture/dns-score.svg)
- [Application packages and runtime calls](architecture/application-packages.svg)
- [SSH from the command handler to Rich](architecture/ssh-rich.svg)
- [Model relationships](architecture/model-relationships.svg)
- [JSON, JSONL and Nuclei with zero findings](architecture/zero-findings.svg)
- [Posture evaluation](architecture/posture-evaluation.svg)
- [Catalog and probe plan](architecture/probe-plan.svg)
- [Coverage states for a legacy cipher sweep](architecture/tls-coverage.svg)
- [Scan and asset identity](architecture/scan-asset-identity.svg)
- [Two findings and their observations in a saved delivery](architecture/delivery-identity.svg)
- [From inputs to consumers](../images/qureddy-architecture.svg)
- [Nine commands and their outputs](../images/scan-routes.svg)
- [Assets, observations and findings in ScanResult](../images/scan-result.svg)

## Scanners

- [OpenSSL runtimes](scanners/dual-openssl.svg)
- [DNS assessments](scanners/dns-assessment.svg)
- [Email source selection](scanners/email-source-selection.svg)
- [Wallet accounts and provider TLS](scanners/wallet-provider.svg)
- [Harvest now, decrypt later](../images/harvest-now-decrypt-later.svg)
- [SSH offers and IKE replies](../images/ssh-ike.svg)
- [Certificate and wallet identities](../images/cert-wallet.svg)
- [DNS and email evidence](../images/dns-email.svg)
- [Directory and image inventories](../images/artifact-inventories.svg)

## Reporting

- [How QuReddy builds reports](../images/qureddy-report-flow.svg)
- [Report files and document conversion](../images/report-outputs.svg)
- [From a TLS handshake to a report](../images/tls-scan-reports.svg)
- [BadSSL evidence](../images/badssl-evidence.svg)
- [Rule guidance and references](../images/badssl-registry.svg)
