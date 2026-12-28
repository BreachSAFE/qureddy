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

[All scan routes](../images/qureddy-architecture.svg) ·
[Inside ScanResult](../images/scan-result.svg) ·
[Report formats](../images/report-outputs.svg) ·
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

Start with the **QuScore** for a TLS endpoint. Follow the teal arrows to
see which observations explain the grade and which reports carry the
evidence. The purple arrows trace file inventories through CBOMkit Theia.

[![Recorded TLS QuScores for BadSSL 453 (D), example.com 715 (B) and the PQC lab 850 (A+). Seven native commands produce a ScanResult. Theia returns a CycloneDX CBOM for directories and images.](../images/scanner-service-map.svg)](../images/scanner-service-map.svg)

[Compare the recorded TLS grades](../../README.md#41-breachsafe-cbom-visualizer) ·
[Trace the BadSSL finding](../masterclasses/architecture.md#4-follow-a-badssl-finding) ·
[Compare all nine inputs and outputs](../images/scan-routes.svg)

In the [PostgreSQL lab](../reference/starttls-profiles.md#32-postgresql-comparison),
enabling hybrid key exchange raised the **QuScore from 590 (D) to 675 (C)**.
The listener negotiated `X25519MLKEM768` and still accepted classical `X25519`
in a separate probe. QuReddy reported [NIST category 3](../quscore.md#2-nist-categories-and-quscore)
for the negotiated ML-KEM component and a **floor of 0** for the classical fallback.

**Direct TLS** starts with a ClientHello.
For an upgrade, select the service with `--starttls` and specify its port.
The [14 modes](../reference/starttls-profiles.md#3-profile-catalog) determine
the exchange before each TLS handshake.

- **Databases** — `postgres`, `mysql`
- **Mail and news** — `smtp`, `lmtp`, `imap`, `pop3`, `sieve`, `nntp`
- **Messaging** — `xmpp`, `xmpp-server`, `irc`
- **File transfer, directory and terminal services** — `ftp`, `ldap`, `telnet`

The [two OpenSSL runtimes in Docker](legacy-openssl.md) provide
[179 candidate cipher suites](../../README.md#31-tls-coverage).
`dependencies[]` identifies the runtimes used. Check `coverage[]` for
gaps before counting accepted suites.

<details>
<summary>Expand the eight stages, every input and the 15 TLS listener modes</summary>

Start at **01 Input**. Read across a row to see which command handles the
target and what it collects. The green routes feed `ScanResult`. The
purple routes end at the Theia inventory. Below **08 Consumers** each
TLS card shows an example port and the first exchange for that mode.

[![QuReddy scan routes from inputs to commands, evidence and reports. Directory and image scans return a CBOM directly. The final panel shows direct TLS and fourteen service upgrades.](../images/qureddy-architecture.svg)](../images/qureddy-architecture.svg)

</details>

[Open the full scanner map](../images/qureddy-architecture.svg) ·
[Read the text tree](../masterclasses/architecture.md#1-from-input-to-report) ·
[Look up a listener](../reference/starttls-profiles.md#3-profile-catalog)

### Which routes share a result

The [CLI](../../src/qureddy/cli/main.py) calls
[`CollectorRegistry.select_scanner`](../../src/qureddy/core/registry.py)
for **TLS**, **SSH** and **IKE**. Four handlers call their scanners
directly. Each native run produces one [`ScanResult`](../../src/qureddy/core/models.py).
The [report writers](../../src/qureddy/cli/_render.py) reuse that result
for every requested format.

| Command | Where collection starts | What the result tells you |
| --- | --- | --- |
| [`scan tls`](../../src/qureddy/cli/scan.py) | [`_run_tls_scan`](../../src/qureddy/scanners/tls/scanner.py) | Compare [negotiated and accepted groups](../quscore.md#5-negotiated-vs-offered), protocol versions, cipher suites and the presented certificate chain. |
| [`scan ssh`](../../src/qureddy/cli/ssh.py) | [`read_kexinit_offer`](../../src/qureddy/scanners/ssh/probe.py) | The [SSH grade](../quscore.md#11-ssh-offers) covers the server’s pre-login offers. SSH and SFTP share this transport. |
| [`scan ike`](../../src/qureddy/cli/ike.py) | [`IKEScanner`](../../src/qureddy/scanners/ike/scanner.py) | Compare [gateway replies](../masterclasses/architecture.md#ssh-offers-and-ike-replies) from IKEv1 Main, IKEv1 Aggressive and IKEv2 discovery. With `--nat-t`, each mode tries UDP 4500 first. |
| [`scan cert`](../../src/qureddy/cli/cert.py) | [`scan_certificates`](../../src/qureddy/scanners/cert/scanner.py) | Inspect PEM chains, DER files or directories offline. [One certificate](../quscore.md#13-offline-certificates) can earn a grade for its key, issuer signature, usage and validity. |
| [`scan wallet`](../../src/qureddy/cli/wallet.py) | [`scan_wallet`](../../src/qureddy/scanners/wallet/scanner.py) | Separate [public account evidence](../masterclasses/architecture.md#certificate-and-wallet-identities) from the provider’s TLS connection. Bitcoin and Litecoin use an indexer. Ethereum uses JSON-RPC. |
| [`scan dns`](../../src/qureddy/cli/dns.py) | [`check_dns` or `import_dns`](../../src/qureddy/scanners/dns/report.py) | Inspect live answers or a snapshot. A [DNS grade](../quscore.md#14-standalone-dns) requires measurements for all seven controls, including DNSSEC and DANE. |
| [`scan email`](../../src/qureddy/cli/email.py) | [`_import_input`](../../src/qureddy/cli/email.py) | The [source](../masterclasses/architecture.md#dns-answers-and-email-evidence) determines the scope. Review publisher policy, one SMTP connection, a signed message, delivery evidence or a provider assessment. |

**QuScore** applies to [eligible evidence](../quscore.md#1-overview).
IKE and wallet scans report observations and findings without a grade.

**File inventories** bypass native scoring. [`scan dir`](../../src/qureddy/cli/artifact.py)
reads a source tree or build directory. [`scan image`](../../src/qureddy/cli/artifact.py)
reads an OCI image. Both call [`CbomkitTheiaAdapter.run`](../../src/qureddy/scanners/artifact/adapter.py)
and return Theia’s CycloneDX CBOM directly. [Compare the two inventories](../masterclasses/architecture.md#how-input-changes-the-claim)
to see which certificates, keys and OpenSSL configurations shipped.
Use `scan cert` to inspect a certificate file and `scan tls` to see which
chain the running service presents.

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

[![Inside ScanResult. Each finding cites one or more observations. Resolve the affected asset and each observation’s asset independently. The summary carries the assessment and its scope.](../images/scan-result.svg)](../images/scan-result.svg)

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
| What makes a result eligible for a grade? | [QuScore](../quscore.md) and [posture and status](../explanation/posture-status-model.md) |
| Did DNS prove a policy or a peer identity? | [DNS evidence and DANE](dns-evidence.md) and [email security](../how-to/scan/masterclass/email-security.md) |
| Which TLS checks used the compatibility helper? | [Legacy OpenSSL](legacy-openssl.md) and [STARTTLS profiles](../reference/starttls-profiles.md) |
| Did an IKE responder accept the proposal? | [IKE exchange walkthrough](../masterclasses/ike.md) |
| Whose public key or certificate did a wallet scan find? | [Account and provider evidence](wallet-scanner-views.md) |

## 3. Investigate a report

[![Native reports and findings come from ScanResult. The document converter reads the CBOM. Public certificate occurrences produce two extra files. The manifest is published last.](../images/report-outputs.svg)](../images/report-outputs.svg)

For a missing certificate, first check `evidence[].certificate` in the
native JSON. Then find its [CBOM component](../reference/cbom.md) and
compare the [two Markdown views](../explanation/markdown-output-architecture.md).
If the [bundle](../../src/qureddy/cli/_render.py)
includes public PEM, [`evidence.csv`](../../src/qureddy/output/certificate_files.py)
links each block in `certificate.pem` to its source observation.

For a missing DefectDojo finding, match `findings[].finding_hash` to
`matcher-name` in `scan.nuclei.jsonl`. If the event is present, check
the separate import in DefectDojo. An inventory component alone does
not produce a Nuclei event.

[Trace a field through every report](../explanation/architecture.md#which-fields-survive-each-export)
or [find the scanner and renderer functions](application-deep-dive.md).
