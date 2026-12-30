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

Follow a scan from the first handshake to the final report. The
[system architecture](architecture.md) shows where QuReddy collects
evidence and calculates **QuScore**. The [application deep dive](application-deep-dive.md)
traces the calls from the CLI to the report writers.

## Contents

1. [Scanner and service map](#scanner-and-service-map)
2. [Architecture guides](#architecture-guides)

## Scanner and service map

Seven native scanners return a `ScanResult`. Directory and container image
scans return a CycloneDX cryptography bill of materials (CBOM) directly.
The gauges show three [recorded TLS assessments](../../README.md#11-compare-cryptographic-exposure)
on the 300–820 TLS scale. The [archived PostgreSQL comparison](architecture.md#how-quscore-measures-the-change)
shows the effect of enabling hybrid key exchange in a local source build.

[![BadSSL scored 398 (F), Cloudflare’s PQ test endpoint 600 (C) and the PQC lab 820 (A+). Confirmed IKEv1 support scored 300 (F). Seven native commands produce a ScanResult. Theia returns a CycloneDX CBOM for directories and images.](../diagrams/architecture/scanner-service-map.svg)](../diagrams/architecture/scanner-service-map.svg)

[Open the full-size map](../diagrams/architecture/scanner-service-map.svg) ·
[Trace a BadSSL finding](../masterclasses/architecture.md#4-follow-a-badssl-finding) ·
[Compare exported fields](../explanation/architecture.md#which-fields-survive-each-export)

## Architecture guides

| What do you want to trace? | Where to start |
| --- | --- |
| Which scanner handles a target, and what can it score? | [Nine scan types](architecture.md#scan-types-and-scoring-scope) · [Runtime boundaries](architecture.md#runtime-boundaries) |
| Which functions run after I enter a command? | [Application deep dive](application-deep-dive.md#3-runtime-call-graph) · [Command handlers](application-deep-dive.md#command-handlers-and-packages) |
| Why did a PostgreSQL endpoint gain 85 points? | [QuScore before and after hybrid key exchange](architecture.md#how-quscore-measures-the-change) |
| Which pre-login offers determine an SSH grade? | [SSH call trace](application-deep-dive.md#ssh) · [QuScore factors](../quscore-methods.md#3-ssh-offers) |
| When does an IKE reply earn a grade? | [Two strongSwan reports](../how-to/scan-ike.md#7-verify-against-a-local-responder) · [IKEv1 exposure](../quscore-methods.md#7-ikev1-exposure) |
| What evidence supports a verdict? | [The result tree](data-model.md#2-the-result-tree) · [Verdict calculation](data-model.md#3-how-a-verdict-is-built) |
| How do I match the same finding in two reports? | [Scan and asset identity](scan-identity.md) · [Finding identifiers](architecture.md#match-a-finding-across-exports) |
| Which TLS checks depend on the legacy helper? | [OpenSSL runtimes](legacy-openssl.md) · [Partial and skipped sweeps](legacy-openssl.md#coverage-and-limits) |
| Why does a DNS report show earned units without a grade? | [Seven DNS controls](dns-evidence.md#standalone-dns-scoring-budget) |
| What can DNS records tell me about a mail delivery? | [DNS and email evidence](dns-evidence.md) · [Email source selection](application-deep-dive.md#email-routing-and-score-scopes) |
| Which wallet observations belong to the provider? | [Wallet accounts and provider evidence](../explanation/wallet-evidence.md) |
| Which exports include the underlying evidence? | [Report formats](architecture.md#choose-a-report-format) · [Trace DKIM and SMTP findings across exports](data-model.md#31-how-findings-appear-in-each-export) |

[Browse the diagram library](../diagrams/README.md) ·
[Explore illustrated guides](../diagrams/guides.md)
