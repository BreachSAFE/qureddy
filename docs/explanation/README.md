# Explanation

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Understanding-oriented background ([Diátaxis](https://diataxis.fr/explanation/)): the concepts and
reasoning behind QuReddy. Return to [the documentation index](../README.md).

## Contents

1. [Topics](#topics)

## Topics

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

1. [Architecture](architecture.md)
2. [Harvest now, decrypt later](hndl.md)
3. [Why hybrid post-quantum key exchange](why-hybrid-pq.md)
4. [CBOM design and CycloneDX interoperability](cbom-design.md)
5. [Threat model and scope](threat-model.md)
6. [Posture status model](posture-status-model.md)
7. [Collector architecture](collector-architecture.md)
8. [Multi-tool fusion](multi-tool-fusion.md)
