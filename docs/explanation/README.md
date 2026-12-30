# Explanation

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Start with the [threat model](threat-model.md) to see which conclusions a scan supports.

## Contents

1. [Topics](#topics)
2. [From observation to decision](#from-observation-to-decision)

## Topics

| Question | Explanation |
| --- | --- |
| Where do observations come from? | [How scanner evidence reaches a report](architecture.md) and [legacy OpenSSL coverage](legacy-openssl.md) |
| Which wallet observations came from the provider? | [Wallet accounts and provider evidence](wallet-evidence.md) |
| Why can a DNS policy be ungraded? | [DNS evidence](dns-evidence.md) and [zero points versus a gap](dns-score.md#a-zero-and-a-gap) |
| How does resolver trust affect a delivery route? | [DNSSEC](dnssec.md) and [SMTP DANE](smtp-dane.md) |
| Which policy applies to a message? | [Inherited policy and signatures](email-policy.md) |
| What changed between two TLS runs? | [TLS and STARTTLS comparisons](tls-comparisons.md) |
| What changes when a signed message is available? | [Mail policy, signatures and transport](../how-to/scan/masterclass/email-security.md#1-choose-the-evidence) |
| How do fallback paths affect a TLS result? | [Harvest now, decrypt later](hndl.md) and [hybrid key exchange](why-hybrid-pq.md) |
| How does evidence become an assessment? | [Posture and status](posture-status-model.md) and [scoring methods](../quscore-methods.md) |
| How does a report preserve evidence? | [CBOM design](cbom-design.md) and [Markdown report design](markdown-output-architecture.md) |

## From observation to decision

[![The threat model defines what the collector can establish. Key exchange evidence informs the posture assessment and the inventory records what the endpoint provided.](../diagrams/explanation/readiness-and-inventory.svg)](../diagrams/explanation/readiness-and-inventory.svg)

<details>
<summary>How endpoint observations support a readiness review</summary>

```mermaid
flowchart TD
    accTitle: How endpoint observations support a readiness review
    accDescr: The threat model defines what the collector can establish. Key exchange evidence informs the posture assessment and the inventory records what the endpoint provided.
    scope["Threat model"] -->|Defines limits| evidence["Endpoint evidence"]:::focus
    collector["Protocol collector"] -->|Records| evidence
    evidence --> exchange["Key exchange observations"]
    exchange --> posture["Readiness assessment"]:::result
    evidence --> assets["Observed cryptographic assets"]
    assets --> inventory["CycloneDX inventory"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>
