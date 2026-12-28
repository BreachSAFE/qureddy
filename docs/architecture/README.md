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

Two commands can inspect the same directory and answer different questions.
[`scan cert`](../../src/qureddy/scanners/cert/scanner.py) assesses certificates
and records the evidence behind each finding. [`scan dir`](../../src/qureddy/cli/artifact.py)
asks Theia to inventory cryptographic files and returns its CycloneDX
cryptography bill of materials (CBOM).

[Open the full architecture diagram](../images/qureddy-architecture.svg) ·
[Follow a BadSSL finding](../masterclasses/architecture.md#4-follow-a-badssl-finding) ·
[Locate a command handler](../contributors/application-deep-dive.md#2-repository-map)

## Contents

1. [Follow the data](#1-follow-the-data)
2. [Find the owner of a decision](#2-find-the-owner-of-a-decision)
3. [Investigate a report](#3-investigate-a-report)

## 1. Follow the data

The [CLI](../../src/qureddy/cli/main.py) uses the command and target to
choose one scan path. Seven native commands produce a [`ScanResult`](../../src/qureddy/core/models.py).
The [report writers](../../src/qureddy/cli/_render.py) reuse that result
for every requested format. Directory and image inventories bypass native
scoring and reporting.

```mermaid
flowchart TD
    accTitle: How the nine QuReddy scan commands produce reports
    accDescr: Seven commands share a ScanResult for scan reports, finding exports and a CycloneDX inventory. HTML and PDF use that inventory. Directory and image scans return a separate Theia CBOM.
    Input["Endpoint · domain · wallet address<br/>file · inbox · directory · image"]
    Input --> CLI["qureddy scan<br/>Select command and target"]:::focus
    CLI -->|Collector registry| Endpoints["tls · ssh · ike"]
    CLI -->|Direct calls| Other["cert · wallet · dns · email"]
    CLI -->|Theia adapter| Files["dir · image"]
    Endpoints --> R["ScanResult"]:::focus
    Other --> R
    Files --> T["Theia CBOM<br/>File inventory"]:::result
    R -->|Review| Human["Rich4 · scan.md"]:::result
    R -->|Automate| Data["JSON · JSONL"]:::result
    R -->|Findings| Events["CSV · Nuclei JSONL<br/>SARIF · OCSF"]:::result
    R -->|Inventory| B["CycloneDX 1.7 CBOM"]
    B -->|Bundle| Views["scan.cdx.json · cbom.md"]:::result
    B -->|Convert JSON| Docs["HTML · PDF"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

For TLS, SSH and IKE, the [collector registry](../../src/qureddy/core/registry.py)
selects a collector. The [command handler](../reference/scan-contract.md)
then runs it.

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
