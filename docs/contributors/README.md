# Contributor documentation

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Process and engineering standards for people changing QuReddy. Separate from the
[Diátaxis](https://diataxis.fr) product docs. Return to [the documentation index](../README.md).

## Contents

1. [Documents](#documents)

## Documents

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

1. [QuReddy application deep dive](application-deep-dive.md)
2. [Coding rules](coding-rules.md): canonical commenting and docstring contract
3. [CLI design rules](cli-design-rules.md)
4. [OSS standards](oss-standards.md)
5. [Code examples: good vs bad](examples.md)
6. [Review process](review-process.md)
7. [Local release gate](local-release-gate.md)
8. [CycloneDX conformance gate](cbom-conformance.md)
