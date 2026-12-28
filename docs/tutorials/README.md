# Tutorials

![BreachSAFE QuReddy](../images/qureddy-header.svg)

[QuReddy](../../README.md) › [Documentation](../README.md)

Learning-oriented lessons ([Diátaxis](https://diataxis.fr/tutorials/)): follow these start to
finish to learn QuReddy by doing. Return to [the documentation index](../README.md).

## Contents

1. [Lessons](#lessons)

## Lessons

1. [Your first post-quantum readiness scan](your-first-scan.md)

```mermaid
flowchart TD
    accTitle: What the first lesson teaches
    accDescr: Read the SSH server offer, examine a TLS handshake and capture a new SSH scan as JSON. The final step checks that the saved report parses.
    Setup["Check the QuReddy command"]:::focus
    Setup --> SSH["Read the SSH server offer"]
    SSH --> TLS["Inspect TLS handshake evidence"]
    TLS --> Export["Repeat the SSH scan as JSON"]
    Export --> Parse["Parse the saved report"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```
