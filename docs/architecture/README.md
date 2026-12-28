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

**Where did this finding come from?** Start with the input, follow the
recorded evidence to a decision, then check what the selected report
can carry. The [architecture masterclass](../masterclasses/architecture.md)
takes that route through BadSSL, DefectDojo and a CycloneDX inventory.

[![Native scans share one result. Software scans return a separate inventory.](../images/qureddy-report-flow.svg)](../images/qureddy-report-flow.svg)

## Contents

1. [Follow the data](#1-follow-the-data)
2. [Find the owner of a decision](#2-find-the-owner-of-a-decision)
3. [Investigate a report](#3-investigate-a-report)

## 1. Follow the data

Seven scanners share a native result. A directory or image scan takes the
software inventory route. Start with the [command map](../contributors/application-deep-dive.md#2-repository-map)
for handler names and the [scanner contract](../reference/scan-contract.md)
for the difference between collector selection and execution.

```mermaid
flowchart TD
    accTitle: Which records own each part of a QuReddy report
    accDescr: Targets determine collection. Native scanners link findings to evidence and produce scoped assessments. File inventories return a separate Theia CBOM.
    T["Target and command"]:::focus --> N["TLS · SSH · IKE · cert<br/>wallet · DNS · email"]
    T --> A["Directory · image"]
    N --> E["Assets and observations"]
    E --> F["Findings and assessment"]
    F --> R["ScanResult"]:::focus
    R --> V["Reports and finding events"]
    R --> B["CycloneDX CBOM"]:::result
    B --> D["HTML and PDF"]
    A --> I["Theia file inventory"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## 2. Find the owner of a decision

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
