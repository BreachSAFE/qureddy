<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy architecture

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Start with the **[system architecture](architecture.md)** for the components,
runtime dependencies and data flow. The **[application deep dive](application-deep-dive.md)**
follows the same paths through the Python packages and function calls.

## Contents

1. [Architecture guides](#architecture-guides)
2. [Scanner and service map](#scanner-and-service-map)

## Architecture guides

| Guide | What it explains |
| --- | --- |
| [System architecture](architecture.md) | How the CLI selects a scanner, where evidence crosses process boundaries and how QuReddy publishes reports |
| [Application deep dive](application-deep-dive.md) | Command handlers, collector selection, scanner calls, error handling and report writers |
| [Data model](data-model.md) | How assets, evidence, findings and assessments fit together in `ScanResult` |
| [Scan and asset identity](scan-identity.md) | Which identifiers change on every run and how to match the same asset or finding across runs |
| [OpenSSL runtimes](legacy-openssl.md) | How the two OpenSSL executables share TLS work and what happens when the legacy helper is missing |
| [DNS and email evidence](dns-evidence.md) | How DNS observations support separate assessments of published policy and message delivery |

For account lookups and the separate provider TLS connection, see
[Wallet accounts and provider evidence](../explanation/wallet-evidence.md).

## Scanner and service map

Seven native scanners return a `ScanResult`. Directory and container image
scans return a CycloneDX cryptography bill of materials (CBOM) directly.
The three gauges compare [recorded TLS QuScores](../../README.md#41-breachsafe-cbom-visualizer).

[Compare the nine commands](architecture.md#scan-types-and-scoring-scope) ·
[Find a STARTTLS service](architecture.md#postgresql-and-smtp-on-the-wire) ·
[Choose a report format](architecture.md#choose-a-report-format)

[![Recorded TLS QuScores for BadSSL 453 (D), example.com 715 (B) and the PQC lab 850 (A+). Seven native commands produce a ScanResult. Theia returns a CycloneDX CBOM for directories and images.](../diagrams/architecture/scanner-service-map.svg)](../diagrams/architecture/scanner-service-map.svg)

[Open the full-size map](../diagrams/architecture/scanner-service-map.svg) ·
[Trace a BadSSL finding](../masterclasses/architecture.md#4-follow-a-badssl-finding) ·
[Compare exported fields](../explanation/architecture.md#which-fields-survive-each-export)
