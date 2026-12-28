# Reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Information-oriented contracts ([Diátaxis](https://diataxis.fr/reference/)): exact, lookup-first
descriptions of what QuReddy produces and how it behaves. Return to
[the documentation index](../README.md).

## Contents

1. [References](#references)

## References

```mermaid
flowchart TD
    accTitle: How to review a QuReddy scan
    accDescr: Use the exit code to check execution. On success, inspect coverage and findings. On failure, look for a category in the report or diagnostics.
    Run["QuReddy scan"]:::focus --> Code{"Exit code"}
    Code -->|0| Report["Review scan coverage"]
    Report --> Findings["Trace findings to evidence"]:::result
    Code -->|Nonzero| Failure["Check the failure category"]
    Failure --> Diagnostics["Review diagnostics"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

1. [CLI reference](cli.md)
2. [Scanner contract](scan-contract.md)
3. [CycloneDX 1.7 CBOM reference](cbom.md)
4. [CBOM occurrence provenance grammar](cbom-occurrence-provenance.md)
5. [JSON output reference](json-schema.md)
6. [Exit codes](exit-codes.md)
7. [Failure category reference](failure-categories.md)
8. [Host integration reference](host-integration.md)
9. [Project milestone reference](milestones.md)
10. [TLS service profiles](starttls-profiles.md)
11. [NIST categories and QuScore](../quscore.md#2-nist-categories-and-quscore)
12. [Email inputs and evidence profiles](email-profiles.md)
13. [Known limitations](known-limitations.md)
