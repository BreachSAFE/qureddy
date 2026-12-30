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

QuReddy has **nine scan commands**. Seven collect evidence in a
`ScanResult` that feeds the assessment and report writers. Directory
and image scans return a CycloneDX inventory directly from Theia.

## Contents

1. [Scanner and service map](#scanner-and-service-map)
2. [Design questions](#design-questions)
3. [Two result paths](#two-result-paths)
4. [Related documentation](#related-documentation)

## Scanner and service map

Follow **TLS** down the map. On BadSSL, two OpenSSL runtimes recorded
the same 3DES cipher during separate TLS 1.0 handshakes. DefectDojo
shows **two findings**. The CycloneDX CBOM links both to **one algorithm**.
[Trace the two findings](../reports/trace-a-finding.md#match-two-findings-to-one-algorithm)
using the saved exports.

[![Nine scan commands and 11 report formats. Seven scanners produce a ScanResult. Directory and image scans return a CycloneDX inventory through Theia.](../diagrams/architecture/scanner-service-map.svg)](../diagrams/architecture/scanner-service-map.svg)

[Open the full map](../diagrams/architecture/scanner-service-map.svg) ·
[Choose a scan](../scans/README.md) ·
[Compare the 11 formats](../reports/trace-a-finding.md#how-findings-appear-in-each-export)

## Design questions

| Question | Read |
| --- | --- |
| What runs in QuReddy and what runs outside it? | [Components and runtime boundaries](architecture.md) |
| Who chooses a collector and calls the scanner? | [Dispatch and collection](application-deep-dive.md) |
| How do assets, observations and findings fit together? | [Result model](data-model.md#2-the-result-tree) |
| What stays the same across executions? | [Scan and asset identity](scan-identity.md) |
| Where does a measurement become a verdict? | [Assessment and validation](assessment.md) |
| Why did a PostgreSQL listener gain 85 points while still accepting X25519? | [Compare three STARTTLS configurations](../reports/compare-scans.md#3-compare-three-postgresql-configurations) |
| How do writers share results and publish files? | [Report publication](report-publication.md) |

## Two result paths

The [data flow diagram](architecture.md#components-and-data-flow) shows
where a live service scan and a container inventory take different paths.

- **Which key exchange did the service negotiate?** `scan tls` records the handshake. The [CLI writers](report-publication.md#writer-inputs) can use the same observations for a terminal report, a PDF and a CycloneDX CBOM. The [MCP tools](../../src/qureddy/mcp/_server.py) return structured TLS or SSH results to the caller.
- **Which certificates ship in the image?** `scan image` passes the image reference to [CBOMkit Theia](../../src/qureddy/cli/artifact.py). The CLI writes the inventory directly to stdout or the file selected with `--output`. Use `scan dir` for a local build directory.

Use the [inventory paths](../scans/files-and-images.md#4-inspect-a-container-image) to locate the packaged certificate. Run `scan cert` on that file and compare `certificate.sha256_fingerprint` with the leaf fingerprint in the TLS report. A match identifies the same certificate in both places.

## Related documentation

- [Command reference](../reference/cli.md) lists inputs, flags and destinations.
- [Scanner scopes](../reference/scan-scope.md) connect each command to the evidence it collects.
- [Engineering guides](../engineering/README.md) trace the implementation of individual scanners.
- [Report examples](../reports/trace-a-finding.md) follow a finding across formats.
