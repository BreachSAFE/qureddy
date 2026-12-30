<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Scanner evidence and scoring scope

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

Six of the [nine scan commands](cli.md) can
produce a QuScore. Compare grades within the same scope. For example,
a certificate can earn an A+ while the service presenting it still
accepts legacy TLS versions.

## Contents

1. [Scan types and scoring scope](#scan-types-and-scoring-scope)
2. [Scanner and service map](#scanner-and-service-map)
3. [Runtime dependencies](#runtime-dependencies)
4. [Coverage limits](#coverage-limits)
   - [DNS and mail](#dns-and-mail)

## Scan types and scoring scope

| Command | Evidence collected | QuScore scope or output |
| --- | --- | --- |
| [`scan tls`](cli/tls.md) | Negotiated and accepted groups, versions, cipher suites and certificate chain | [TLS path](../reports/quscore-methods.md#what-did-qureddy-grade) with a measured protocol, accepted suite and identifiable endpoint leaf |
| [`scan ssh`](cli/ssh.md) | Pre-login key exchanges, host keys, ciphers and MACs for SSH and SFTP | [Server offers](../reports/quscore-methods.md#3-ssh-offers) with a classified host key and at least one exchange with a recorded level |
| [`scan ike`](cli/ike.md) | IKEv1 Main, IKEv1 Aggressive and IKEv2 discovery or [offline strongSwan review](../scans/ike.md#81-review-strongswan-sessions-offline) | [Gateway replies and findings](../masterclasses/architecture.md#ssh-offers-and-ike-replies), 300 (F) only for confirmed IKEv1 support |
| [`scan cert`](cli/cert.md) | Keys, issuer signatures, usage and validity in PEM chains, DER files or directories | [One certificate](../reports/quscore-methods.md#5-offline-certificates) per grade. Bundles and directories yield inventories. |
| [`scan wallet`](cli/wallet.md) | Public account and signing evidence, plus the provider’s TLS connection | [Account and provider findings](../masterclasses/architecture.md#certificate-and-wallet-identities), ungraded |
| [`scan dns`](cli/dns.md) | Live DNS answers or a [saved snapshot](cli/dns-snapshots.md#saved-dns-snapshots) | [Domain policy](../reports/quscore-methods.md#6-standalone-dns). One to six measured controls give a provisional score. All seven are required for a grade. |
| [`scan email`](cli/email.md) | Publisher records, SMTP sessions, signed messages and provider reports | [Policy, transport, message, delivery or provider](../reports/quscore-methods.md#4-email), according to the input |
| [`scan dir`](cli/artifacts.md#directory-input) | Cryptographic files in a source tree or build directory | Theia CBOM of files on disk |
| [`scan image`](cli/artifacts.md#image-reference-and-access) | Cryptographic files packaged in an OCI image | Theia CBOM of files shipped |

## Scanner and service map

Seven native scanners return a `ScanResult`. Directory and container image
scans return a CycloneDX cryptography bill of materials (CBOM) directly.
The gauges show three [recorded TLS assessments](../../README.md#11-compare-cryptographic-exposure)
on the 300 to 820 TLS scale. The [archived PostgreSQL comparison](../reports/compare-scans.md#3-compare-three-postgresql-configurations)
shows the effect of enabling hybrid key exchange in a local source build.

[![BadSSL scored 398 (F), Cloudflare’s PQ test endpoint 600 (C) and the PQC lab 820 (A+). Confirmed IKEv1 support scored 300 (F). Seven native commands produce a ScanResult. Theia returns a CycloneDX CBOM for directories and images.](../diagrams/architecture/scanner-service-map.svg)](../diagrams/architecture/scanner-service-map.svg)

[Open the full-size map](../diagrams/architecture/scanner-service-map.svg) ·
[Trace a BadSSL finding](../masterclasses/architecture.md#4-follow-a-badssl-finding) ·
[Compare exported fields](../concepts/architecture.md#which-fields-survive-each-export)

## Runtime dependencies

| Boundary | What leaves QuReddy | What comes back |
| --- | --- | --- |
| [Installed IKE sessions](../scans/ike.md#21-read-an-installed-session) | During discovery, QuReddy can read matching local state through `swanctl`. Use `--no-local-sessions` to skip it. | IKE version, selected IKE and ESP algorithms and available packet counters |
| [Recorded IKE sessions](../scans/ike.md#81-review-strongswan-sessions-offline) | QuReddy reads local client transcripts offline. | IKE and ESP proposals, peer authentication method and input digest |
| [TLS](../concepts/legacy-openssl.md) and [live IKE](../masterclasses/ike.md) | Local OpenSSL and `ike-scan` processes receive probe arguments and contact the target. | Parsed handshake or proposal evidence, tool details and coverage gaps |
| [SSH](../engineering/endpoint-scanners.md#ssh) | A socket connection exchanges protocol identification with the server. | The server banner and pre-login algorithm offers |
| [Wallet providers](../concepts/wallet-evidence.md#4-trust-boundaries) | An indexer or RPC provider receives the public account identifier. | Account observations. A separate connection supplies provider certificate evidence. |
| [DNS and email](../concepts/dns-evidence.md#shared-collection) | Live requests depend on the selected source, from DNS questions to a verified SMTP connection. | Publication records, message evidence or transport observations with separate scopes |
| [Directory and image inventory](../../src/qureddy/scanners/artifact/adapter.py) | Theia receives a directory path or image reference. | A CycloneDX document checked by the adapter and passed through by the CLI |
| [Document conversion](../../src/qureddy/output/document.py) | A local `breachsafe-pdf` process receives CBOM bytes on standard input. | HTML or PDF bytes |

For a certificate file, [`scan cert`](../engineering/certificate-and-wallet-scanners.md#certificate-capture-and-replay)
reads the certificate offline. For a live TLS service, the collector records
the chain the peer presented. A certificate found in a container image
may never appear in a handshake.

## Coverage limits

**TLS.** A skipped sweep leaves a gap for that runtime. The primary and
[legacy OpenSSL runtimes](../concepts/legacy-openssl.md#coverage-and-limits)
can test the same suite. Check `coverage[]` and `evidence[]` for the same
protocol and suite across both runtimes. In the [saved TLS report](../samples/tls/pq.cloudflareresearch.com.json),
both recorded `AES128-GCM-SHA256` on TLS 1.2.

**SSH.** The server advertises its algorithms before the client chooses
one. The [offer grade](../scans/ssh.md#4-read-the-verdict) can appear while
readiness remains `unknown`.

**IKE.** A rejection applies to one proposal. The [first strongSwan scan](../samples/ike/strongswan-rejected.pdf)
recorded only rejections. The [current policy](../reports/quscore-methods.md#7-ike-exposure) scores those replies **600 C**. In the [second scan](../samples/ike/strongswan-confirmed.pdf),
the gateway rejected two proposals and accepted an IKEv1 Main Mode proposal.
That acceptance confirmed [IKEv1 support](../scans/ike.md#5-interpret-the-result)
and set QuScore to **300 (F)**.

### DNS and mail

[![Check the DNS response, resolver verdict and MX routes to identify the missing control.](../diagrams/reference/ungraded-dns.svg)](../diagrams/reference/ungraded-dns.svg)

| Observation | How to interpret it |
| --- | --- |
| Provisional DNS score | Read `summary.quscore.gaps`. [Saved snapshots](cli/dns-snapshots.md#saved-dns-snapshots) cover up to five controls. DNSSEC and DANE require live checks. |
| SPF or DMARC missing | Check `evidence[].dns`. Confirmed absence can earn zero. A failed lookup leaves a gap. |
| DNSSEC `indeterminate` | Check the [resolver and validation receipts](email-profiles.md#use-a-trusted-dns-validator) before classifying the zone as unsigned. |
| No DANE credit | A null MX declares that the domain accepts no mail. For a published route, verify [MX selection and TLSA trust](../concepts/smtp-dane.md#reading-smtp-dane-coverage), then compare the peer certificate. |
| Domain policy score | Check [one SMTP connection](cli/smtp.md#smtp-server-targets) for transport evidence or verify an [original message](cli/saved-email.md#saved-email-evidence) for DKIM. |
| SMTP exit `2` | Read the [SMTP outcome](cli/smtp.md#smtp-outcomes). An EHLO reply that omits required STARTTLS establishes an adverse result. A connection failure leaves transport unassessed. |

To trace a TXT policy finding, follow `findings[].evidence_ids` to the DNS
record in `scan.json`. Match its finding hash in the [CBOM annotations](cbom.md#findings-as-annotations).
The subject can be the `endpoint` root. If the native report lacks the record,
check `coverage[]` and the [failure category](failure-categories.md).

[Command reference](cli.md) · [Command handlers](../architecture/application-deep-dive.md#command-handlers-and-packages) · [All inputs and outputs](../images/scan-routes.svg)
