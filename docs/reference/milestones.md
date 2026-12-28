# Project milestone reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

Check the [latest release](https://github.com/BreachSAFE/qureddy/releases/latest)
for shipped changes. Use the [milestone tracker](https://github.com/BreachSAFE/qureddy/milestones)
for open work. Labels, priorities and owners change there.

## Contents

1. [Check a release](#1-check-a-release)
2. [Find the affected component](#2-find-the-affected-component)

## 1. Check a release

Run `qureddy --version` in the same environment that produced the report.
Compare it with the [changelog](../../CHANGELOG.md) and the [CLI reference](cli.md).
For Docker, include the image digest in a bug report. The `latest` tag
can point to a different build on a later run.

[![Check the input and coverage before the saved JSON. A missing observation goes to the scanner. A wrong grade with the right evidence belongs to scoring. A difference confined to one output belongs to that format.](../diagrams/reference/locate-a-regression.svg)](../diagrams/reference/locate-a-regression.svg)

<details>
<summary>Find the first place a result differs</summary>

```mermaid
flowchart TD
    accTitle: Find the first place a result differs
    accDescr: Check the input and coverage before the saved JSON. A missing observation goes to the scanner. A wrong grade with the right evidence belongs to scoring. A difference confined to one output belongs to that format.
    Start["Unexpected result"]:::focus --> E{"Expected evidence in scan.json?"}
    E -->|No| Scanner["Check collection and coverage"]:::result
    E -->|Yes| G{"Wrong in the summary?"}
    G -->|Yes| Grade["Check scoring and scope"]:::result
    G -->|No| Report["Check the affected format"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 2. Find the affected component

Use reports from one [bundle](cli.md#10-output-formats) for comparison.
Include the command, scope, expected result and the first field that differs.
Remove credentials and private message content. Follow the
[security policy](../../SECURITY.md) for private disclosures.

| Symptom | Relevant GitHub milestones |
| --- | --- |
| Missing DNS answer or trust decision | [scan-dns](https://github.com/BreachSAFE/qureddy/milestone/130), [DNS Security](https://github.com/BreachSAFE/qureddy/milestone/121) |
| Mail policy, SMTP or message verification | [Email](https://github.com/BreachSAFE/qureddy/milestone/114), [Email Security](https://github.com/BreachSAFE/qureddy/milestone/112) |
| Unexpected protocol evidence | [TLS negotiation](https://github.com/BreachSAFE/qureddy/milestone/34), [SSH](https://github.com/BreachSAFE/qureddy/milestone/25), [IKE](https://github.com/BreachSAFE/qureddy/milestone/29) |
| Key or certificate inventory | [Certificates](https://github.com/BreachSAFE/qureddy/milestone/55), [offline certificates](https://github.com/BreachSAFE/qureddy/milestone/95), [wallet](https://github.com/BreachSAFE/qureddy/milestone/65) |
| Assessment or reporting mismatch | [QuScore](https://github.com/BreachSAFE/qureddy/milestone/102), [CLI output](https://github.com/BreachSAFE/qureddy/milestone/66), [CBOM](https://github.com/BreachSAFE/qureddy/milestone/53) |
| Directory or image inventory | [Artifact CBOM](https://github.com/BreachSAFE/qureddy/milestone/67). These scans return a Theia inventory directly. |
| Instructions disagree with the CLI | [Documentation](https://github.com/BreachSAFE/qureddy/milestone/129) |
