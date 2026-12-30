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

Seven scanners return a `ScanResult`. The directory and image commands return a CycloneDX inventory. Follow the [two paths](#two-result-paths) to see where QuReddy collects evidence, applies scoring rules and writes reports.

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

[![Native scans return a ScanResult to the CLI or MCP. Directory and image scans use CBOMkit Theia to write a CycloneDX inventory.](../diagrams/architecture/result-paths.svg)](../diagrams/architecture/result-paths.svg)

**A TLS service and the image that runs it answer different questions.**

- **Which key exchange did the service negotiate?** `scan tls` records the handshake. The [CLI writers](report-publication.md#writer-inputs) can use the same observations for a terminal report, a PDF and a CycloneDX CBOM. The [MCP tools](../../src/qureddy/mcp/_server.py) return structured TLS or SSH results to the caller.
- **Which certificates ship in the image?** `scan image` passes the image reference to [CBOMkit Theia](../../src/qureddy/cli/artifact.py). The CLI writes the inventory directly to stdout or the file selected with `--output`. Use `scan dir` for a local build directory.

Use the [inventory paths](../scans/files-and-images.md#4-inspect-a-container-image) to locate the packaged certificate. Run `scan cert` on that file and compare `certificate.sha256_fingerprint` with the leaf fingerprint in the TLS report. A match identifies the same certificate in both places.

## Related documentation

- [Command reference](../reference/cli.md) lists inputs, flags and destinations.
- [Scanner scopes](../reference/scan-scope.md) connect each command to the evidence it collects.
- [Engineering guides](../engineering/README.md) trace the implementation of individual scanners.
- [Report examples](../reports/trace-a-finding.md) follow a finding across formats.
