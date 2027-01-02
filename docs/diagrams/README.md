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

Browse the [illustrated guides](guides.md) for commands, scoring and examples.
The maps below trace a scan through the application and into a report.

## Contents

1. [QuScore examples](#quscore-examples)
2. [Architecture](#architecture)
3. [Scanners](#scanners)
4. [Reporting](#reporting)

## QuScore examples

[![Three TLS group policies on a single listener.](../samples/tls/policy/comparison.svg)](../masterclasses/tls-security.md#6-from-post-quantum-support-to-enforcement)

The December 2026 comparison below spans three different listeners.

[![BadSSL scored 398 F, Cloudflare’s PQ test endpoint 600 C and the local PQC lab 820 A+.](reporting/read-quscore.svg)](reporting/read-quscore.svg)

Open a report, then [check the arithmetic](../reports/quscore.md#4-what-do-the-reports-show).

| Scope | Visual | Evidence |
| --- | --- | --- |
| TLS offer | [BadSSL · 398 (F)](../samples/tls/badssl.com.pdf) | [3DES, deprecated protocols and static RSA](../samples/tls/badssl.com.cdx.json) |
| TLS session | [Cloudflare PQ test · 600 (C)](../samples/tls/pq.cloudflareresearch.com.pdf) | [Hybrid exchange, X25519 fallback and three legacy exposures](../samples/tls/pq.cloudflareresearch.com.cdx.json) |
| Alternate TLS probe | [PQC lab · 820 (A+)](../samples/tls/pqc-lab.pdf) | [ML-KEM-1024 with ML-DSA-87](../samples/tls/pqc-lab.cdx.json) |
| IKEv1 exposure | [strongSwan · 300 (F)](../samples/ike/strongswan-confirmed.pdf) | [Compare the rejected proposals](../samples/ike/strongswan-rejected.pdf) |
| Archived PostgreSQL comparison | [710 (B) to 795 (A)](architecture/postgres-quscore.svg) | [The 85-point change and the 850 (A+) control](../reference/starttls-profiles.md#32-postgresql-comparison) |
| SSH offers | [Five factors before login](architecture/ssh-rich.svg) | [How the exchange floor affects the score](../reports/quscore-methods.md#3-ssh-offers) |
| DNS | [804 (A+) or 804 provisional](architecture/dns-score.svg) | [Measured zero versus an unresolved CAA check](../concepts/dns-score.md#standalone-dns-scoring-budget) |
| Email message | [606 (C) with a verified signature](../images/dkim-pass.png) | [Signed message and public key](../../tests/artifacts/README.md#1-try-the-built-image) |
| Email delivery | [725 (B) for one recorded hop](explanation/delivery-risks.svg) | [SMTP and DKIM factors](../../tests/artifacts/reports/delivery.json) |
| Certificate | [Two public certificates, each 850 (A+)](../images/pqc-certificate.png) | [Subject key, issuer, usage and validity](../reports/quscore-methods.md#5-offline-certificates) |

A [provisional email policy subtotal](../images/email-policy.png) has no
letter grade. In this example, 125 points depend on the unresolved DANE
check. The [policy with complete coverage](../images/email-saved-policy.png)
earned 750 (A).

## Architecture

- [From scan to report](architecture/result-paths.svg) · [Compare native scans and file inventories](../architecture/README.md#two-result-paths)
- [Scanner and service map](architecture/scanner-service-map.svg)
- [PostgreSQL QuScore before and after hybrid key exchange](architecture/postgres-quscore.svg)
- [How a resolver finds the authoritative MX answer](masterclasses/dns-lookup.svg)
- [DNSSEC wire exchange, signing keys, SMTP and report diagrams](guides.md#masterclasses)
- [Why a secure MX can appear alongside unresolved DNSSEC](architecture/dnssec-verdict.svg) · [Follow the evidence](../concepts/dnssec.md#from-dns-query-to-pdf)
- [DNSSEC trust from root key to signed mail routes](architecture/dnssec-chain.svg)
- [DNS control weights and eligibility for QuScore](architecture/dns-score.svg)
- [SSH from the command handler to Rich](architecture/ssh-rich.svg)
- [Model relationships](architecture/model-relationships.svg)
- [Two delivery findings in JSON, JSONL and Nuclei](architecture/delivery-exports.svg)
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
