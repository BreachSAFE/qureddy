<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Data model and relationships

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](README.md)

A [`ScanResult`](../../src/qureddy/core/models.py) describes a run, its subject and the evidence behind each conclusion. Use the [JSON field reference](../reference/json-schema.md) for serialized reports and the [model catalog](../reference/model-catalog.md) for Python types.

## Contents

1. [1. Report subjects and assessments](#1-report-subjects-and-assessments)
2. [2. The result tree](#2-the-result-tree)
3. [3. How a verdict is built](#3-how-a-verdict-is-built)
4. [4. From result to report](#4-from-result-to-report)

## 1. Report subjects and assessments

The `target` field identifies the subject of a report. Its
[type](../../src/qureddy/core/target_models.py) determines which connection
details apply. For example, a DNS resolver can supply evidence about a
domain without becoming the subject of the assessment.

| Target type | Input | Assessment scope |
| --- | --- | --- |
| `ScanTarget` | TLS, SSH, IKE or an explicit SMTP server | The selected endpoint. An SMTP check covers one connection. |
| `ScanTarget` | Public wallet address | A public account. `subject` holds the address and `locator` identifies the provider. |
| `CertificateTarget` | Local certificate file or directory | The certificates at the supplied path. Multiple certificates retain their observations without a combined grade. |
| `DNSDomainTarget` | Live domain or saved DNS snapshot | Published DNS records. The summary carries a `DNSScore` and sets readiness to `not_applicable`. |
| `EmailDomainTarget` | Mail domain, original message, inbox or saved receipt | The supplied policy, message, delivery or provider evidence. |

A result can carry assessments for different subjects. The primary
assessment belongs to `summary.quscore`. The [summary reference](../reference/json-schema.md#10-summary)
describes when additional scores apply. Resolve the subject before
assigning a score to a finding.

## 2. The result tree

Native scans share one `ScanResult`. Directory and container image scans
use Theia’s separate [inventory path](../../README.md#61-output-formats).

[![A ScanResult groups the run context, evidence, findings, assets and summary. Resolve each evidence reference, then follow the two independent asset IDs.](../images/scan-result.svg)](../images/scan-result.svg)

The [output index](../../src/qureddy/output/index.py) rejects duplicate
IDs within a collection and unresolved links when it builds the lookup
tables. A finding must cite at least one observation. For example, a
delivery finding can cite a DNS answer about its parent domain. Resolve
the two `asset_id` fields separately.

<details>
<summary>Expand the result tree with target types, coverage and provenance</summary>

```mermaid
flowchart TD
    accTitle: Detailed ScanResult relationships
    accDescr: The result holds scan metadata, the target, dependencies, coverage, assets, evidence, findings and the summary. Dotted lines trace references between records.
    ScanResult --> ScanMetadata --> ScanProvenance
    ScanResult --> ReportTarget
    ReportTarget --> ScanTarget
    ReportTarget --> CertificateTarget
    ReportTarget --> EmailDomainTarget
    ReportTarget --> DNSDomainTarget
    ScanResult --> RuntimeDependency
    ScanResult --> CoverageReceipt
    ScanResult --> Asset
    ScanResult --> Evidence
    Evidence --> ProbeResult --> ProbeCommand
    Evidence --> CertificateDetails
    Evidence --> DNSObservation
    Evidence -. asset_id .-> Asset
    Finding -. asset_id .-> Asset
    Finding -. evidence_ids .-> Evidence
    ScanResult --> Finding
    ScanResult --> ScanSummary --> ScanInterpretation
    ScanInterpretation --> InterpretationDisplay --> PostureEvaluation
    ScanInterpretation --> PostureAxes
```

</details>

- `Evidence` records the source, observation type and confidence. It can
  carry protocol details such as a [public certificate](../reference/json-schema.md#7-evidence)
  or a DNS answer. `RegistryIdentifier` preserves a protocol identifier's
  namespace, value and case sensitivity.
- `Finding.evidence_ids` preserves the ordered list of sources. A flat
  export can select one primary observation while carrying all the IDs.
- `CoverageReceipt` records which checks ran. A check can fail or remain
  untested without producing a finding.
- `ScanSummary` records the finding count, readiness and applicable scores.
  Its optional `interpretation` explains the posture assessment.

## 3. How a verdict is built

For TLS, SSH and IKE, the [posture calculation](../../src/qureddy/scanners/common/posture.py)
uses findings, observations and failure information. It tracks five
dimensions in `PostureAxes`. These are `pqc_support`, `key_exchange`,
`downgrade_resistance`, `authentication` and `protocol_hygiene`.

[![Findings and evidence supply posture signals and facts. The five axes and the policy evaluation feed ScanInterpretation and the final summary.](../diagrams/architecture/posture-evaluation.svg)](../diagrams/architecture/posture-evaluation.svg)

<details>
<summary>Trace each input to the posture calculation</summary>

```mermaid
flowchart TD
    accTitle: How endpoint observations inform the posture assessment
    accDescr: Observations and findings supply signals for the five posture axes. Normalized facts inform the evaluation. The interpretation carries the axes and the evaluation into the summary.
    Inputs["Findings and evidence"]:::focus --> Signals["PostureSignals"]
    Signals --> Axes["PostureAxes"]
    Inputs --> Facts["PostureFacts"]
    Axes -->|pqc_support| Facts
    Facts --> Evaluation["PostureEvaluation"]
    Evaluation -->|Display| Interpretation["ScanInterpretation"]
    Axes --> Interpretation
    Interpretation --> Summary["ScanSummary"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

A TLS endpoint can negotiate a hybrid key exchange and still present a
certificate with a classical signature. The interpretation keeps key
exchange and authentication separate. It also records the policy version,
reason codes and evidence references behind the assessment.

## 4. From result to report

The [report writers](../../src/qureddy/cli/_render.py) read the same frozen
`ScanResult` for each requested format. The finding model derives
`cwe_ids` from the [rule mapping](../../src/qureddy/core/cwe.py) before
rendering.

A projection can carry fewer fields than the native result. A finding-only
stream, for example, can be empty when the result still contains observations.
[Publication](report-publication.md) explains how the writers share that
result. [Trace a finding](../how-to/trace-a-finding.md) follows one across
files.

[Identity rules](scan-identity.md) · [Assessment](assessment.md) · [Generated reference](../reference/model-catalog.md)
