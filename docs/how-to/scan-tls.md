<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# How to scan a TLS endpoint

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

Use `qureddy scan tls` to check which versions, key exchanges and
cipher suites a listener accepts. Each scan makes several connections.
Choose the connection mode for that port and replace each example host
with a service you are authorized to test.

## Contents

1. [Prerequisites](#1-prerequisites)
2. [Scan a direct TLS endpoint](#2-scan-a-direct-tls-endpoint)
3. [Scan a STARTTLS endpoint](#3-scan-a-starttls-endpoint)
4. [Machine output](#4-machine-output)
5. [Read the verdict](#5-read-the-verdict)
6. [Troubleshoot](#6-troubleshoot)
7. [Custom SNI](#7-custom-sni)
8. [Related documentation](#8-related-documentation)

## 1. Prerequisites

[Install QuReddy](install.md) and [select a supported OpenSSL build](install.md#7-select-openssl-for-tls).
Check the local executable before contacting a target.

```sh
qureddy --version
qureddy capabilities
```

Confirm that the selected OpenSSL supports `X25519MLKEM768`. Set
`QUREDDY_OPENSSL` to the absolute executable path if the wrong build
is selected. A [capability check](../reference/cli.md#qureddy-capabilities)
only reports what the local installation can test.

## 2. Scan a direct TLS endpoint

Use direct TLS when the server expects a TLS handshake immediately.
HTTPS defaults to port 443. Specify the port for another listener,
such as IMAP over TLS on 993.

```sh
qureddy scan tls www.example.org
qureddy scan tls mail.example.org:993
```

Read each terminal report separately. QuReddy tests TLS 1.3 hybrid
groups, pure ML-KEM groups and a classical X25519 control. It probes
cipher suites separately, checks older TLS versions and records the
certificates the server presents. Certificate inventory does not
establish chain trust.

## 3. Scan a STARTTLS endpoint

Use the cleartext port and the application's upgrade protocol. To check
the IMAP service on port 143, request the IMAP upgrade before TLS.

```sh
qureddy scan tls mail.example.org:143 --starttls imap
```

[![On the usual IMAPS port, TLS starts immediately. On the cleartext IMAP port, choose the IMAP STARTTLS profile and check that the server accepts the upgrade before examining TLS.](../diagrams/scanners/imap-starttls.svg)](../diagrams/scanners/imap-starttls.svg)

<details>
<summary>Choose the right TLS probe for IMAP</summary>

```mermaid
flowchart TD
    accTitle: Choose the right TLS probe for IMAP
    accDescr: On the usual IMAPS port, TLS starts immediately. On the cleartext IMAP port, choose the IMAP STARTTLS profile and check that the server accepts the upgrade before examining TLS.
    Service{"Which IMAP listener?"}:::focus
    Service -->|IMAPS on 993| Direct["Start TLS directly"]
    Service -->|IMAP on 143| Upgrade["Use --starttls imap"]
    Upgrade --> Accepted{"Upgrade accepted?"}
    Accepted -->|No| Failure["Inspect upgrade failure"]
    Accepted -->|Yes| Handshake["Check the TLS handshake"]:::result
    Direct --> Handshake
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

`scan.starttls_mode` records the requested upgrade. Check for a
negotiated TLS session in `evidence[]` before concluding it worked.
The [STARTTLS catalog](../reference/starttls-profiles.md#3-profile-catalog)
lists all 14 modes. Some [cipher checks require direct TLS](../reference/starttls-profiles.md#5-failure-and-coverage-states).

For SMTP, use `scan tls` with `--starttls smtp` to examine TLS options.
To check one connection with peer verification, follow the
[SMTP walkthrough](scan/masterclass/email-security.md#check-a-live-smtp-connection).

## 4. Machine output

To compare reports from the same scan, write a [bundle](../reference/cli.md#10-output-formats)
to a fresh directory. Save the exit status before inspecting the files.

```sh
qureddy scan tls mail.example.org:143 --starttls imap --output-dir reports/imap
```

Check `manifest.json` for the published files. Use `scan.json` for
evidence and `scan.cdx.json` for the cryptographic inventory.
For a single JSON document on stdout, run the following separately.
It starts a new scan and sends diagnostics to stderr.

```sh
qureddy scan tls www.example.org --format json > tls.json 2> tls.log
```

## 5. Read the verdict

Open `reports/imap/scan.json` from the bundle. A completed scan can
still have missing checks. Read the fields in this order.

| Field | What to check |
| --- | --- |
| `scan.status`, `summary.failure_category` | Check for a collection error even if some probes succeeded. |
| `coverage[]` | Inspect the scope, state and reason for each incomplete or skipped check. |
| `evidence[]` | Compare `probe_role` and `expected_group` with `observation_type` and `negotiated_group`. A requested group alone establishes no peer support. |
| `summary.quscore` | Read the [endpoint grade](../quscore-methods.md#scoring-pillars) and the points in `factors`. A grade requires a successful offer or negotiation with a protocol version and cipher suite. |
| `summary.readiness` and `summary.highest_severity` | A successful hybrid exchange can coexist with a critical finding. Review each finding separately. |
| `summary.interpretation.hndl_exposure` | Check whether a classical fallback was also observed. |

For a worked example, [compare three archived PostgreSQL scans](sample-output.md#postgresql-over-starttls).
Changing key exchange raised the grade from **710 (B)** to **795 (A)**.
The hybrid configuration still accepted a classical fallback.

A successful `X25519MLKEM768` probe and a separate successful
`X25519` control can produce `transitional_hybrid` readiness and
`protected_defeasible` exposure. The [posture guide](../explanation/posture-status-model.md#3-many-to-many-examples)
explains how the two observations contribute to the result.

## 6. Troubleshoot

For [exit 2](../reference/exit-codes.md#2-the-codes), check the host, port,
connection mode and [failure category](../reference/failure-categories.md).
For exit `3`, repeat the local capability check. For exit `4`, check the
target syntax, options and output path. Use `-vv` for diagnostic logs on
stderr. The [timeout](../reference/cli.md#4-qureddy-scan-tls) applies to
each probe, so the entire scan can take longer.

## 7. Custom SNI

To reach a virtual host on a specific listener, supply its DNS name as
Server Name Indication (SNI). The connection still goes to the IP address.

```sh
qureddy scan tls 192.0.2.10:443 --sni www.example.org
```

[Check the requested name and response](scan-ip-with-sni.md) separately.
The command line alone cannot establish which virtual host replied.

## 8. Related documentation

- [Compare evidence across scans](use-cases.md)
- [Read JSON in CI](json-output-for-ci.md)
- [Generate a CBOM](generate-a-cbom.md)
- [CLI reference](../reference/cli.md#4-qureddy-scan-tls)
