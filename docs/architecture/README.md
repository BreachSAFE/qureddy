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

Follow a target from the command line to a report. Seven of the
[nine scan commands](../reference/cli.md#2-qureddy-scan) collect evidence
in a shared `ScanResult`. The other two inventory a directory or container
image and return a CycloneDX cryptography bill of materials (CBOM) directly.

[Open the full architecture diagram](../images/qureddy-architecture.svg) ·
[Follow a BadSSL finding](../masterclasses/architecture.md#4-follow-a-badssl-finding) ·
[Locate a command handler](../contributors/application-deep-dive.md#2-repository-map)

## Contents

1. [Follow the data](#1-follow-the-data)
   - [Scanner and service map](#scanner-and-service-map)
   - [PostgreSQL and SMTP on the wire](#postgresql-and-smtp-on-the-wire)
   - [Which routes share a result](#which-routes-share-a-result)
2. [Trace a finding to its evidence](#2-trace-a-finding-to-its-evidence)
3. [Investigate a report](#3-investigate-a-report)

## 1. Follow the data

### Scanner and service map

Start at **01 Input**. Read across a row to see which command handles the
target and what it collects. Follow the green routes down to `ScanResult`
and its reports. The purple routes end at the Theia inventory.

The panel below **08 Consumers** expands the `scan tls` row. Each card
shows an example port and what the collector sends first.

[![QuReddy scan routes from inputs to commands, evidence and reports. Directory and image scans return a CBOM directly. The final panel shows direct TLS and fourteen service upgrades.](../images/qureddy-architecture.svg)](../images/qureddy-architecture.svg)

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

| Command | First exchange | What the scan measures |
| --- | --- | --- |
| `scan tls` with `--starttls postgres` | PostgreSQL answers [`SSLRequest`](https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-SSL) with `S` to allow TLS. | TLS capabilities of the database listener. |
| `scan tls` with `--starttls smtp` | The SMTP server advertises STARTTLS after EHLO and accepts the upgrade with [`220`](https://www.rfc-editor.org/rfc/rfc3207.html#section-4). | Versions, groups and suites accepted across TLS probes. |
| `scan email` with `HOST:587` | The client requires STARTTLS and checks the certificate and hostname. | The outcome of one SMTP connection. |

The [TLS connection builder](../../src/qureddy/scanners/tls/connection.py)
passes the selected mode to OpenSSL. The [email scanner](../../src/qureddy/scanners/email/submission.py)
opens its own SMTP connection. With a bare `HOST:465` it starts TLS
immediately. A failed upgrade can produce a finding without a negotiated cipher.

### Which routes share a result

The [CLI](../../src/qureddy/cli/main.py) asks the
[collector registry](../../src/qureddy/core/registry.py) to select a
collector for TLS, SSH and IKE. The other four native handlers call
their scanners directly. All seven pass a [`ScanResult`](../../src/qureddy/core/models.py)
to the [report writers](../../src/qureddy/cli/_render.py), which reuse it for
every requested format.

| Command | Collector and evidence |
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
inventory directly. Compare the [measured source directory and image
inventories](../how-to/sample-output.md#6-compare-a-source-tree-and-container-images)
to see what the base image adds.

The [document converter](../../src/qureddy/output/document.py) reads the
native CBOM JSON. When QuReddy captures public PEM certificates, the
bundle also includes [`certificate.pem` and `evidence.csv`](../../src/qureddy/output/certificate_files.py).

## 2. Trace a finding to its evidence

In a saved `badssl.com:443` scan, the server accepted `DES-CBC3-SHA`
over TLS 1.0. The probe timed out before it finished checking the other
candidates. That leaves the full list incomplete. The successful 3DES
handshake still supports a `tls.transport.weak` finding.

[![BadSSL scan. The weak-cipher finding cites the TLS 1.0 protocol sweep. A separate record captures the accepted cipher for the inventory. Both observations identify the same asset.](../images/badssl-evidence.svg)](../images/badssl-evidence.svg)

Open [`scan.json`](../reference/json-schema.md) and follow the IDs.

| Start with | Match it to | What you learn |
| --- | --- | --- |
| `findings[].asset_id` | `assets[].id` | Which asset the finding concerns. |
| Each value in `findings[].evidence_ids` | `evidence[].id` | Which observations support the finding. |
| `evidence[].asset_id` | `assets[].id` | Which asset supplied that observation. It can differ from the affected asset. |
| `findings[].rule_id` | [Finding registry](../../src/qureddy/data/registry.json) | Which rule supplies guidance and weakness mappings. |

In this example the [finding](../../src/qureddy/scanners/tls/_legacy_findings.py)
names the cipher in `algorithm` and cites the **protocol sweep**. The
individual `tls.legacy.cipher` observation supplies a separate inventory
record. For the complete path, [follow the BadSSL finding](../masterclasses/architecture.md#4-follow-a-badssl-finding).

Check `coverage[]` for skipped or incomplete checks and `summary` for the
assessment. A [coverage gap](../../src/qureddy/core/coverage.py) can exist
without a finding. The [score scope](../../src/qureddy/core/score_policy.py)
determines what the grade describes.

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
For a missing DefectDojo finding, match `findings[].finding_hash` to
`matcher-name` in `scan.nuclei.jsonl`. If the event is present, check
the separate import in DefectDojo. An inventory component alone does
not produce a Nuclei event.

[Trace a field through every report](../explanation/architecture.md#6-report-publication)
or [find the scanner and renderer functions](../contributors/application-deep-dive.md).
