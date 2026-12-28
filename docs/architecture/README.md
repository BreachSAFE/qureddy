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

Follow a target from the command line to a report. The [nine scan commands](../reference/cli.md#2-qureddy-scan)
accept different kinds of evidence. For TLS alone, the same collector can
start a handshake immediately or speak one of **14 application protocols**
before the handshake.

[Open the full architecture diagram](../images/qureddy-architecture.svg) ·
[Follow a BadSSL finding](../masterclasses/architecture.md#4-follow-a-badssl-finding) ·
[Locate a command handler](../contributors/application-deep-dive.md#2-repository-map)

## Contents

1. [Follow the data](#1-follow-the-data)
   - [Scanner and service map](#scanner-and-service-map)
   - [PostgreSQL and SMTP on the wire](#postgresql-and-smtp-on-the-wire)
   - [Which routes share a result](#which-routes-share-a-result)
2. [Find the owner of a decision](#2-find-the-owner-of-a-decision)
3. [Investigate a report](#3-investigate-a-report)

## 1. Follow the data

### Scanner and service map

For TLS, start with a listener card. For every other scan, start at **01 Input**.
Follow one row across to the command and the evidence it can collect.
The green routes feed `ScanResult`. The two purple routes deliver their
own CycloneDX cryptography bill of materials (CBOM).

[![QuReddy scan routes. Direct TLS and fourteen service upgrades lead to the TLS collector. Each input has a route to its command and evidence. Native results flow into reports. Directory and image inventories go directly to CycloneDX.](../images/qureddy-architecture.svg)](../images/qureddy-architecture.svg)

[Open at full size](../images/qureddy-architecture.svg) ·
[Read the text tree](../masterclasses/architecture.md#1-from-input-to-report) ·
[Look up a listener](../reference/starttls-profiles.md#3-profile-catalog)

### PostgreSQL and SMTP on the wire

The service port tells QuReddy **where to connect**. The mode tells it
**what to send first**. `scan tls` defaults to port 443 even when you
specify `--starttls`. Use the actual port of the listener.

```sh
qureddy scan tls db.example.org:5432 --starttls postgres
qureddy scan tls smtp.example.org:587 --starttls smtp
qureddy scan email smtp.example.org:587
```

```mermaid
flowchart TD
    accTitle: PostgreSQL and SMTP entry points to TLS
    accDescr: The PostgreSQL and SMTP capability scans use different upgrades to reach the same TLS probes. The email command measures a single SMTP connection and checks peer identity.
    PG["PostgreSQL · 5432"] --> P["scan tls<br/>--starttls postgres"]
    S["SMTP · 587"] --> T["scan tls<br/>--starttls smtp"]
    S --> M["scan email"]
    P --> PR["SSLRequest"]
    T --> TR["EHLO then STARTTLS"]
    M --> MR["EHLO then STARTTLS"]
    PR -->|Accepted| Cap["TLS capability probes"]:::focus
    TR -->|Accepted| Cap
    MR -->|Accepted| Peer["One SMTP session<br/>Check peer identity"]:::focus
    Cap --> A["Endpoint assessment"]:::result
    Peer --> B["Transport assessment"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

The [TLS collector](../../src/qureddy/scanners/tls/connection.py) passes the
selected mode to OpenSSL. It can try several handshakes to learn which
versions, groups and suites work. The [SMTP check](../../src/qureddy/scanners/email/submission.py)
requires STARTTLS on the example port and checks the certificate and hostname
for one session. A bare `HOST:465` starts TLS immediately. If an upgrade
fails, the report can record the failure without claiming a negotiated cipher.

### Which routes share a result

The [CLI](../../src/qureddy/cli/main.py) asks the
[collector registry](../../src/qureddy/core/registry.py) to select a
collector for TLS, SSH and IKE. The other four native handlers call
their scanners directly. All seven pass a [`ScanResult`](../../src/qureddy/core/models.py)
to the [report writers](../../src/qureddy/cli/_render.py), which reuse it for
every requested format.

| Command | Who collects the evidence? |
| --- | --- |
| [`scan tls`](../../src/qureddy/cli/scan.py) | [`NativeTLSCollector`](../../src/qureddy/collectors/native.py) handles direct TLS and every upgrade mode. |
| [`scan ssh`](../../src/qureddy/cli/ssh.py) | [`NativeSSHCollector`](../../src/qureddy/collectors/native.py) reads the banner and server offers for SSH and SFTP endpoints. |
| [`scan ike`](../../src/qureddy/cli/ike.py) | [`IKEScanner`](../../src/qureddy/scanners/ike/scanner.py) uses `ike-scan` for IKEv1 Main Mode, IKEv1 Aggressive Mode and IKEv2 discovery. |
| [`scan cert`](../../src/qureddy/cli/cert.py) | The certificate scanner examines X.509 files, chains or directories offline. |
| [`scan wallet`](../../src/qureddy/cli/wallet.py) | The address selects Bitcoin, Litecoin or Ethereum. The report separates the account from the provider. |
| [`scan dns`](../../src/qureddy/cli/dns.py) | Live lookups or saved records supply evidence for publication, DNSSEC and DANE checks. |
| [`scan email`](../../src/qureddy/cli/email.py) | The target and options select domain policy, an SMTP connection, an original message or a saved receipt. |

A directory can follow either of two routes. `scan cert` reads certificates
into native evidence. [`scan dir`](../../src/qureddy/cli/artifact.py) asks
Theia to inventory cryptographic files. [`scan image`](../../src/qureddy/scanners/artifact/adapter.py)
runs Theia against the container image. Both Theia commands return their
inventory directly.

The [document converter](../../src/qureddy/output/document.py) reads the
native CBOM JSON. When QuReddy captures public PEM certificates, the
bundle also includes [`certificate.pem` and `evidence.csv`](../../src/qureddy/output/certificate_files.py).

## 2. Find the owner of a decision

[`scan.json`](../reference/json-schema.md) stores assets, evidence and
findings in separate arrays. A finding’s `evidence_ids` identify observations
in this scan. Its `references` cite external guidance. The dotted arrows
show where to look up related records, including the
[finding registry](../../src/qureddy/data/registry.json) outside the report.

```mermaid
flowchart TD
    accTitle: How to trace a decision inside ScanResult
    accDescr: Findings and evidence link independently to assets. Each finding cites observations by evidence ID and can draw guidance from the registry by rule ID. Coverage reports which checks ran. The summary records the assessment for its scope.
    R["ScanResult<br/>scan · target · dependencies"]:::focus
    R -->|Decision| F["findings[]<br/>severity · references"]:::focus
    R -->|Assessment| S["summary<br/>readiness · scoped scores"]
    R -->|Checks| C["coverage[]<br/>scope · state"]
    F -. rule_id .-> G["Finding registry<br/>guidance · CWE mappings"]
    F -. evidence_ids .-> E["evidence[]<br/>id · source · observation_type"]:::result
    F -. asset_id .-> A["assets[]<br/>id · locator"]:::result
    E -. asset_id .-> A
    S -. when a factor cites evidence .-> E
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

Resolve the finding’s `asset_id` and each observation’s `asset_id`
independently. A finding about one email delivery can cite a DNS answer
for the parent domain. Check the [score scope](../../src/qureddy/core/score_policy.py)
and any [coverage receipts](../../src/qureddy/core/coverage.py) before
interpreting a grade. A check can fail without producing a finding.

[Scanner rules](../reference/crypto-registry.md#1-trace-a-report-field)
classify observations. During result assembly, QuReddy
[assigns identities and updates evidence links](../../src/qureddy/core/ids.py).
It also [merges guidance](../../src/qureddy/core/rules.py)
for registered rules. Exporters select fields from that result. Use
`finding_hash` to match a conclusion across reports that carry it.

| Question | Start here |
| --- | --- |
| Where does a new field belong? | [Data model](data-model.md) and [native JSON](../reference/json-schema.md) |
| Why did two observations get different IDs? | [Scan identity](scan-identity.md) and [CBOM occurrence provenance](../reference/cbom-occurrence-provenance.md) |
| Where did the mitigation or CWE come from? | [Finding registry](../reference/crypto-registry.md) |
| What makes a result eligible for a grade? | [QuScore](../quscore.md) and [posture and status](../explanation/posture-status-model.md) |
| Did DNS prove a policy or a peer identity? | [DNS evidence and DANE](dns-evidence.md) and [email security](../how-to/scan/masterclass/email-security.md) |
| Which TLS checks used the compatibility helper? | [Legacy OpenSSL](legacy-openssl.md) and [STARTTLS profiles](../reference/starttls-profiles.md) |
| Did an IKE responder accept the proposal? | [IKE exchange walkthrough](../masterclasses/ike.md) |
| Whose public key or certificate did a wallet scan find? | [Account and provider evidence](wallet-scanner-views.md) |

## 3. Investigate a report

For a missing certificate, first check `evidence[].certificate` in the
native JSON. Then find its [CBOM component](../reference/cbom.md) and
compare the [two Markdown views](../explanation/markdown-output-architecture.md).
For a missing ticket, start at `findings[]` instead. A captured
certificate and a remediation ticket represent different decisions.

[Trace a field through every report](../explanation/architecture.md#6-report-publication)
or [find the scanner and renderer functions](../contributors/application-deep-dive.md).
