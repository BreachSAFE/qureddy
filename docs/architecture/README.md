<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy architecture

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Follow a request from the caller to the report. Start with the [system overview](architecture.md) for the component boundaries or pick the decision you need to trace.

## Contents

1. [Design questions](#design-questions)
2. [Two result paths](#two-result-paths)
3. [Related documentation](#related-documentation)

## Design questions

| Question | Read |
| --- | --- |
| What runs in QuReddy and what runs outside it? | [Components and runtime boundaries](architecture.md) |
| Who chooses a collector and calls the scanner? | [Dispatch and collection](application-deep-dive.md) |
| How do assets, observations and findings fit together? | [Result model](data-model.md#2-the-result-tree) |
| What stays the same across executions? | [Scan and asset identity](scan-identity.md) |
| Where does a measurement become a verdict? | [Assessment and validation](assessment.md) |
| How do writers share results and publish files? | [Report publication](report-publication.md) |

## Two result paths

```mermaid
flowchart TD
    accTitle: QuReddy result paths
    accDescr: A native scanner returns a ScanResult to the caller. The CLI can render it in several formats. The artifact adapter returns a CycloneDX inventory to the CLI.
    CLI[CLI] -->|Native input| Native[Native scanner]
    MCP[MCP tool] --> Native
    Native --> Result[ScanResult]
    Result -->|CLI| Writers[Report writers]
    Result -->|MCP| Reply[Structured reply]
    CLI -->|Artifact input| Adapter[Theia adapter]
    Adapter --> Inventory[CycloneDX inventory]
```

A native scan supplies one result to all requested writers. The artifact
path supplies a finished inventory. A CycloneDX file can come from either
path, so the file extension alone cannot tell you which checks ran.

## Related documentation

- [Command reference](../reference/cli.md) lists inputs, flags and destinations.
- [Scanner scopes](../reference/scan-scope.md) connect each command to the evidence it collects.
- [Engineering guides](../engineering/README.md) trace the implementation of individual scanners.
- [Report examples](../how-to/trace-a-finding.md) follow a finding across formats.
