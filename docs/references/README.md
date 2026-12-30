<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Cryptography and CBOM sources

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Report fields](../reference/README.md)

Start with the role an algorithm played. A TLS session can use hybrid key
agreement while the server's certificate carries a classical signature.
Each field leads to a different standard.

## Contents

1. [Read an algorithm in a report](#1-read-an-algorithm-in-a-report)
2. [Follow a protocol decision](#2-follow-a-protocol-decision)
3. [Interpret an inventory](#3-interpret-an-inventory)

## 1. Read an algorithm in a report

[![A negotiated group identifies a key agreement. The issuer signature and subject public key identify separate certificate properties. CycloneDX maps those facts to components and relationships.](../diagrams/reference/algorithm-roles.svg)](../diagrams/reference/algorithm-roles.svg)

<details>
<summary>Choose the specification by the role of the observation</summary>

```mermaid
flowchart TD
    accTitle: Choose the specification by the role of the observation
    accDescr: A negotiated group identifies a key agreement. The issuer signature and subject public key identify separate certificate properties. CycloneDX maps those facts to components and relationships.
    E["Observed cryptography"]:::focus
    E --> G["Negotiated group"]
    E --> S["Issuer signature"]
    E --> K["Subject public key"]
    G --> F["Key agreement<br/>TLS and ML-KEM"]:::result
    S --> A["Signature scheme"]:::result
    K --> U["Algorithm and key usage"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

| Observation | Primary source | What to look up |
| --- | --- | --- |
| `negotiated_group` includes ML-KEM | [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) and [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | The TLS group combines a traditional exchange with an ML-KEM parameter set. Check which group actually negotiated. |
| `certificate.signature_algorithm` names ML-DSA | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | The issuer's signature algorithm and parameter set |
| A signature uses SLH-DSA | [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | The stateless hash-based signature scheme |
| A certificate has a subject key and an issuer signature | [RFC 5280 §4.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1) | Read the subject's public key separately from the algorithm that signed the certificate. |

The ML-KEM parameter sets 512, 768 and 1024 correspond to NIST security
categories 1, 3 and 5 respectively. A category describes a cryptographic
primitive. [QuScore](../quscore-methods.md#nist-categories-and-quscore) describes
a specific assessment. A category on one observation cannot determine
the grade of an entire service.

## 2. Follow a protocol decision

| Question | Specification | QuReddy evidence |
| --- | --- | --- |
| Did the mail domain pass the applicable DMARC checks? | [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html) supersedes RFCs 7489 and 9091. | [Published policy and message evidence](../how-to/scan/masterclass/email-security.md) answer different questions. |
| Is a mail route authenticated? | [SMTP DANE](https://www.rfc-editor.org/rfc/rfc7672.html) and [MTA-STS](https://www.rfc-editor.org/rfc/rfc8461.html) | [DNS trust and route selection](../architecture/dns-evidence.md) precede a claim about a TLSA record. A policy indicator alone leaves the HTTPS policy contents unknown. |
| Did a gateway establish an authenticated tunnel? | [IKEv2](https://www.rfc-editor.org/rfc/rfc7296.html), [multiple key exchanges](https://www.rfc-editor.org/rfc/rfc9370.html) and [IKEv1 deprecation](https://www.rfc-editor.org/rfc/rfc9395.html) | [IKE discovery](../masterclasses/ike.md) can identify a rejection or transform. Authenticated session evidence is separate. |

Check a document's status before quoting a migration deadline. For example,
the [initial public draft of SP 800-131A Rev. 3](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd)
describes proposals. Use the applicable final publication for a compliance decision.

## 3. Interpret an inventory

The [CycloneDX JSON reference](https://cyclonedx.org/docs/1.7/json/)
defines `cryptoProperties`. Its four asset types describe an algorithm,
a certificate, a protocol or related cryptographic material. An inventory
can contain several components for one observation.

Follow the [certificate example](../masterclasses/architecture.md#6-follow-the-certificate-into-cyclonedx)
to resolve the public key and signature references. For an exported document,
use the [field guide](../reference/cbom.md), [occurrence grammar](../reference/cbom-occurrence-provenance.md)
and [conformance procedure](../engineering/cbom-conformance.md) together.
A schema can check the document's structure. Completeness requires the
original observations.
