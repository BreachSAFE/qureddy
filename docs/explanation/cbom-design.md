# CBOM design and CycloneDX interoperability

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

[![Diátaxis explanation](https://img.shields.io/badge/Di%C3%A1taxis-explanation-8250df?style=flat-square)](https://diataxis.fr/explanation/)

A [saved delivery](../../tests/artifacts/reports/delivery.cdx.json) has
six cryptographic components, two observations and a score of 725. The
score describes one delivery. Each observation can identify several
assets, so component counts alone cannot tell you how many checks ran.

## Contents

1. [Two consumers, different needs](#1-two-consumers-different-needs)
2. [The document shape](#2-the-document-shape-native-cyclonedx-throughout)
3. [What a consumer can rely on](#3-what-a-consumer-can-rely-on)
4. [Decision: native structures](#4-decision-native-structures-settled)

## 1. Two consumers, different needs

An inventory reader wants to know which algorithms, protocols, keys and
certificates appeared. A reviewer also needs to know where each observation
came from, what the scanner concluded and which checks it could complete.
Those questions require different ways to read the same CBOM.

Consider the saved delivery. The imported SMTP session names a TLS 1.3
cipher suite and the group `X25519MLKEM768`. QuReddy can list the protocol,
group, AES and SHA-384 separately. The original negotiation remains one
observation. Its source tells the reviewer that the session came from a
receipt. A new connection to that server could yield different results.

The [JSON report](../reference/json-schema.md) retains the complete scan
records. The CBOM groups them by the cryptographic assets they describe.
Directory and image scans return [Theia’s inventory](../reference/cli.md#7-qureddy-scan-dir)
directly. The QuReddy-specific links below apply to the CBOM built from
a QuReddy scan result.

## 2. The document shape: native CycloneDX throughout

Start at `metadata.component`. Its `bom-ref` is always `endpoint`,
even for a domain, a saved message or a certificate file. This root can
carry findings and occurrences itself. That matters when the scanner can
describe a missing policy or an unsuccessful probe without identifying
any cryptographic asset.

[![A finding annotation points to the scan root or an emitted asset. Its subject has finding properties with evidence references. Occurrences with those references can be on the root or on other components.](../diagrams/reporting/cbom-subjects.svg)](../diagrams/reporting/cbom-subjects.svg)

<details>
<summary>Two kinds of finding subjects in a CBOM</summary>

```mermaid
flowchart TD
    accTitle: Two kinds of finding subjects in a CBOM
    accDescr: A finding annotation points to the scan root or an emitted asset. Its subject has finding properties with evidence references. Occurrences with those references can be on the root or on other components.
    Annotation["Finding annotation"]:::focus -->|subjects| Subject{"Which reference?"}
    Subject -->|endpoint| Root["Scan root"]
    Subject -->|Asset reference| Asset["Cryptographic component"]
    Root --> Verdict["Finding properties"]
    Asset --> Verdict
    Verdict -->|evidence_id| Observations["Matching occurrences across the document"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

A component’s `cryptoProperties` describe the asset. A finding’s
`annotations[].subjects` identifies the component or root that owns the
verdict. The matching [finding properties](../reference/cbom.md#finding-scoped-verdict-properties)
supply the machine-readable severity, readiness, rule and evidence references.

The evidence can be elsewhere in the document. For example, parsing one
certificate can attach the same occurrence to the certificate, its issuer
signature algorithm and its subject key algorithm. Count distinct
`evidence_id` values to count observations. Summing the occurrences on
all three components would count that certificate observation three times.

## 3. What a consumer can rely on

| Question | Where to look |
| --- | --- |
| What was examined? | `metadata.component` and the `qureddy:target.*` metadata properties |
| What did the scanner observe? | `components[]`, the root’s `provides` references and evidence occurrences |
| What did a finding conclude? | Its annotation and the properties under the same finding key on its subject |
| Did the scan finish, and which checks ran? | `qureddy:scan.status`, any failure category and all `qureddy:scan.coverage` entries |
| What does the score measure? | The [method, scope and factor sources](../reference/cbom.md#3-metadata) for that assessment |

A DNS policy report can contain a score breakdown and no cryptographic
components. A TLSA digest can add a hash algorithm to the inventory without
any SMTP connection. A verified SMTP session can establish a peer identity
even when the local certificate parser could not inventory the leaf. Read
the [source and coverage](../reference/cbom.md#dns-and-email-evidence)
before interpreting the presence or absence of an asset.

## 4. Decision: native structures (settled)

The inventory shares one algorithm component across uses. A batch of
deliveries can include both a passing and a failing DKIM signature with
the same algorithm. A single verdict on that algorithm would hide one
result. QuReddy gives each finding its own key and keeps the delivery
grade with the evidence for that delivery.

In the [two-delivery example](../../tests/test_email_cbom_scopes.py), both
deliveries use `rsa-sha256`. One records X25519 and scores 640. The other
records X25519MLKEM768 and scores 725. The CBOM lists the signing method
once. Each delivery keeps its own score, and the primary score is 640.

### Rationale against `vulnerabilities`

A classical signature, an unverified message and a failed probe are
different observations. None alone establishes an exploitable vulnerability.
A NIST category also cannot tell a reviewer which client selected an
offered exchange. QuReddy records its conclusions as annotations so
consumers can inspect the rule and its evidence before deciding on action.
For a field-by-field example, see the
[CBOM reference](../reference/cbom.md#7-findings-evidence-and-verdicts).
