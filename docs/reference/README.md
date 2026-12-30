# Reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Use the [CLI reference](cli.md) for commands and the [JSON schema](json-schema.md) for report fields.

## Contents

1. [References](#references)
2. [Investigate a scan](#investigate-a-scan)

## References

| Question | Reference |
| --- | --- |
| Which flags and inputs are supported? | [Commands](cli.md#2-qureddy-scan), [STARTTLS modes](starttls-profiles.md), [mail inputs](email-profiles.md) |
| What did DNS establish? | [DNSSEC and route evidence](../architecture/dns-evidence.md#reading-smtp-dane-coverage), [trusted validators](email-profiles.md#use-a-trusted-dns-validator) |
| Why is the result ungraded? | [QuScore eligibility](../quscore-methods.md#when-a-grade-is-missing-or-limited), [NIST categories](../quscore-methods.md#nist-categories-and-quscore), [coverage limits](known-limitations.md) |
| What produced a finding? | [Evidence](json-schema.md#7-evidence), [registry guidance](json-schema.md#finding-registry), [scanner contract](scan-contract.md) |
| What survives an export? | [Output formats](cli.md#10-output-formats), [CycloneDX CBOM](cbom.md), [occurrence provenance](cbom-occurrence-provenance.md) |
| What should automation check? | [Exit codes](exit-codes.md), [failure categories](failure-categories.md), [host integration](host-integration.md) |
| Where is the underlying standard? | [Standards by protocol and report field](../references/README.md) |
| Where is a change tracked? | [Releases and milestones](milestones.md) |

## Investigate a scan

[![Use the exit code to check execution. On success, inspect coverage and findings. On failure, look for a category in the report or diagnostics.](../diagrams/reference/review-a-scan.svg)](../diagrams/reference/review-a-scan.svg)

<details>
<summary>How to review a QuReddy scan</summary>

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

</details>
