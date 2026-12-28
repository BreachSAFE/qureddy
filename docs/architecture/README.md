<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy architecture

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Follow a target from the command line to a report. Seven of the
[nine scan commands](../reference/cli.md#2-qureddy-scan) collect evidence
in a shared `ScanResult`. The other two inventory a directory or container
image and return a CycloneDX cryptography bill of materials (CBOM) directly.

[All scan routes](../diagrams/architecture/qureddy-architecture.svg) ·
[Inside ScanResult](../diagrams/architecture/scan-result.svg) ·
[Report formats](../diagrams/reporting/report-outputs.svg) ·
[Worked example on BadSSL](../masterclasses/architecture.md#4-follow-a-badssl-finding)

## Contents

1. [Follow the data](#1-follow-the-data)
   - [Scanner and service map](#scanner-and-service-map)
   - [Which routes share a result](#which-routes-share-a-result)
   - [PostgreSQL and SMTP on the wire](#postgresql-and-smtp-on-the-wire)
2. [Trace a finding to its evidence](#2-trace-a-finding-to-its-evidence)
3. [Investigate a report](#3-investigate-a-report)

## 1. Follow the data

### Scanner and service map

[![Nine scan commands. TLS, SSH, IKE, certificate, wallet, DNS and email scans produce a ScanResult. Directory and image inventories return a CBOM from Theia.](../diagrams/architecture/scan-routes.svg)](../diagrams/architecture/scan-routes.svg)

| Commands | Diagram and walkthrough |
| --- | --- |
| `scan tls` | [How do direct TLS and 14 upgrade modes reach the same collector?](#postgresql-and-smtp-on-the-wire) |
| `scan ssh`, `scan ike` | [Which algorithms did the server offer or select?](../masterclasses/architecture.md#ssh-offers-and-ike-replies) |
| `scan cert`, `scan wallet` | [Whose key did the scanner find?](../masterclasses/architecture.md#certificate-and-wallet-identities) |
| `scan dns`, `scan email` | [Did the scanner read a policy, verify a connection or examine a message?](../masterclasses/architecture.md#dns-answers-and-email-evidence) |
| `scan dir`, `scan image` | [Why can a source tree and its image produce different inventories?](../masterclasses/architecture.md#how-input-changes-the-claim) |

<details>
<summary>Expand the eight stages, every input and the 15 TLS listener modes</summary>

Start at **01 Input**. Read across a row to see which command handles the
target and what it collects. The green routes feed `ScanResult`. The
purple routes end at the Theia inventory. Below **08 Consumers** each
TLS card shows an example port and the first exchange for that mode.

[![QuReddy scan routes from inputs to commands, evidence and reports. Directory and image scans return a CBOM directly. The final panel shows direct TLS and fourteen service upgrades.](../diagrams/architecture/qureddy-architecture.svg)](../diagrams/architecture/qureddy-architecture.svg)

</details>

[Open the full scanner map](../diagrams/architecture/qureddy-architecture.svg) ·
[Read the text tree](../masterclasses/architecture.md#1-from-input-to-report) ·
[Look up a listener](../reference/starttls-profiles.md#3-profile-catalog)

### Which routes share a result

The [CLI](../../src/qureddy/cli/main.py) uses the
[collector registry](../../src/qureddy/core/registry.py) for TLS, SSH and
IKE. The other four native handlers call their scanners directly. Each
native command passes one [`ScanResult`](../../src/qureddy/core/models.py)
to the [report writers](../../src/qureddy/cli/_render.py) for every requested format.

| Command | Collector and evidence |
| --- | --- |
| [`scan tls`](../../src/qureddy/cli/scan.py) | [`NativeTLSCollector`](../../src/qureddy/collectors/native.py) handles direct TLS and every upgrade mode. |
| [`scan ssh`](../../src/qureddy/cli/ssh.py) | [`NativeSSHCollector`](../../src/qureddy/collectors/native.py) reads the banner and server offers for SSH and SFTP endpoints. |
| [`scan ike`](../../src/qureddy/cli/ike.py) | [`IKEScanner`](../../src/qureddy/scanners/ike/scanner.py) uses `ike-scan` for IKEv1 Main Mode, IKEv1 Aggressive Mode and IKEv2 discovery. |
| [`scan cert`](../../src/qureddy/cli/cert.py) | The offline scanner reads DER files, PEM files with one or more certificates, and directories. |
| [`scan wallet`](../../src/qureddy/cli/wallet.py) | The address selects Bitcoin, Litecoin or Ethereum. The report separates the account from the provider. |
| [`scan dns`](../../src/qureddy/cli/dns.py) | Live lookups or saved records supply evidence for publication, DNSSEC and DANE checks. |
| [`scan email`](../../src/qureddy/cli/email.py) | The target and options select domain policy, an SMTP connection, an original message or a saved receipt. |

A directory can follow either of two routes. `scan cert` reads certificates
into native evidence. [`scan dir`](../../src/qureddy/cli/artifact.py) asks
Theia to inventory cryptographic files. [`scan image`](../../src/qureddy/scanners/artifact/adapter.py)
runs Theia against the container image. Both Theia commands return their
inventory directly. Theia can identify a certificate file without
establishing whether the application ever loads it.

### PostgreSQL and SMTP on the wire

The service port tells QuReddy **where to connect**. The [listener mode](../reference/starttls-profiles.md#3-profile-catalog)
tells it **what to send first**. `scan tls` defaults to port 443 even when you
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

## 2. Trace a finding to its evidence

[![Inside ScanResult. Each finding cites one or more observations. Resolve the affected asset and each observation’s asset independently. The summary carries the assessment and its scope.](../diagrams/architecture/scan-result.svg)](../diagrams/architecture/scan-result.svg)

In a saved `badssl.com:443` scan, the server accepted `DES-CBC3-SHA`
over TLS 1.0. The probe timed out before it finished checking the other
candidates. That leaves the full list incomplete. The successful 3DES
handshake still supports a `tls.transport.weak` finding.

[![BadSSL scan. The weak-cipher finding cites the TLS 1.0 protocol sweep. A separate record captures the accepted cipher for the inventory. Both observations identify the same asset.](../diagrams/reporting/badssl-evidence.svg)](../diagrams/reporting/badssl-evidence.svg)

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

During assembly, QuReddy [assigns IDs and updates evidence links](../../src/qureddy/core/ids.py).
It [merges references](../../src/qureddy/core/rules.py) from the scanner
and the [rule registry](../reference/crypto-registry.md#1-trace-a-report-field),
keeping each URL once. DNS and email retain their scanner wording.
For other registered rules, new findings also inherit description and
remediation text. Exporters read the assembled finding. Use `finding_hash`
to compare it across reports that carry the hash.

| Question | Start here |
| --- | --- |
| Where does a new field belong? | [Data model](data-model.md) and [native JSON](../reference/json-schema.md) |
| Why did two observations get different IDs? | [Scan identity](scan-identity.md) and [CBOM occurrence provenance](../reference/cbom-occurrence-provenance.md) |
| Where did the mitigation or CWE come from? | [Finding registry](../reference/crypto-registry.md) |
| What makes a result eligible for a grade? | [QuScore](../reporting/quscore.md) and [posture and status](../reporting/posture-status-model.md) |
| Did DNS prove a policy or a peer identity? | [DNS evidence and DANE](../scanners/dns/evidence.md) and [email security](../masterclasses/email-security.md) |
| Which TLS checks used the compatibility helper? | [Legacy OpenSSL](../scanners/tls/openssl-runtimes.md) and [STARTTLS profiles](../reference/starttls-profiles.md) |
| Did an IKE responder accept the proposal? | [IKE exchange walkthrough](../masterclasses/ike.md) |
| Whose public key or certificate did a wallet scan find? | [Account and provider evidence](../scanners/wallet/evidence.md) |

## 3. Investigate a report

[![Native reports and findings come from ScanResult. The document converter reads the CBOM. Public certificate occurrences produce two extra files. The manifest is published last.](../diagrams/reporting/report-outputs.svg)](../diagrams/reporting/report-outputs.svg)

For a missing certificate, first check `evidence[].certificate` in the
native JSON. Then find its [CBOM component](../reference/cbom.md) and
compare the [two Markdown views](../reporting/markdown.md).
If the [bundle](../../src/qureddy/cli/_render.py)
includes public PEM, [`evidence.csv`](../../src/qureddy/output/certificate_files.py)
links each block in `certificate.pem` to its source observation.

For a missing DefectDojo finding, match `findings[].finding_hash` to
`matcher-name` in `scan.nuclei.jsonl`. If the event is present, check
the separate import in DefectDojo. An inventory component alone does
not produce a Nuclei event.

[Trace a field through every report](../explanation/scan-evidence.md#which-fields-survive-each-export)
or [find the scanner and renderer functions](application-deep-dive.md).
