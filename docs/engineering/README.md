# QuReddy engineering

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Maintainers and authorized contributors can start with the [development guide](development.md).
For bug reports and feedback, see [Contributing to QuReddy](../../CONTRIBUTING.md).

## Contents

1. [Development](#development)
2. [Review a change](#review-a-change)
3. [Release checks](#release-checks)

## Development

| Task | Read first |
| --- | --- |
| Follow a finding through the product | [Architecture masterclass](../masterclasses/architecture.md) and [architecture map](../architecture/README.md) |
| Trace a command | [Application deep dive](../architecture/application-deep-dive.md) and [scanner contract](../reference/scan-contract.md) |
| Follow a DNS or email finding | [Domain evidence](../architecture/dns-evidence.md), [mail routing](../architecture/application-deep-dive.md#email-routing-and-score-scopes) and [scoring](../quscore-methods.md) |
| Change an interface | [CLI design](cli-design-rules.md) and [data model](../architecture/data-model.md) |
| Prepare a change | [Setup](development.md#3-set-up-a-development-environment), [coding rules](coding-rules.md) and [examples](examples.md) |
| Verify a change | [Testing](development.md#6-testing), [review process](review-process.md) and [CycloneDX conformance](cbom-conformance.md) |

## Review a change

For a user-facing change, update the command example and the page that
explains its result. Link to the [CLI reference](../reference/cli.md)
for the full list of options. When an example records a real scan, give
the input, the scope and the fields readers can verify on their own.

[![Start with the affected component and its coding rules. Review user-visible contracts separately from tests, and keep release evidence with the candidate artifacts.](../diagrams/engineering/review-paths.svg)](../diagrams/engineering/review-paths.svg)

<details>
<summary>Review a change from implementation through release</summary>

```mermaid
flowchart TD
    accTitle: Review a change from implementation through release
    accDescr: Start with the affected component and its coding rules. Review user-visible contracts separately from tests, and keep release evidence with the candidate artifacts.
    Change["One proposed change"]:::focus
    Change --> Internals["Trace the affected component"]
    Change --> Contract["Identify the public behavior"]
    Internals --> Rules["Check code and tests"]
    Contract --> Output["Check CLI and report formats"]
    Rules --> Review["Review the pull request"]:::result
    Output --> Review
    Review -->|Release candidate| Gate["Verify the built artifacts"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## Release checks

Run the [local release gate](release/local-release-gate.md) from a clean checkout.
Use the [release evidence guide](release/oss-standards.md#2-release-evidence)
to match the build artifacts and manifest to the candidate commit.
