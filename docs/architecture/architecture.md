<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# QuReddy system architecture

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](README.md)

A deployment can carry several certificates. A TLS handshake reveals which one the server presented for a particular hostname. Follow both paths below to see how QuReddy records those observations and where each CycloneDX inventory comes from.

## Contents

1. [Components and data flow](#components-and-data-flow)
2. [Entry points](#entry-points)
3. [Dependency direction](#dependency-direction)
4. [Runtime boundaries](#runtime-boundaries)
5. [Result ownership](#result-ownership)

## Components and data flow

Trace the two paths by the object that crosses the scanner boundary.

[![The CLI renders native ScanResult objects and the MCP server returns them as structured data. Theia supplies a separate CycloneDX inventory for files and images.](../diagrams/architecture/result-paths.svg)](../diagrams/architecture/result-paths.svg)

With `scan tls`, the [native writer](../../src/qureddy/output/cbom.py)
builds a CBOM from the same observations used for the assessment. With
`scan image`, the [artifact handler](../../src/qureddy/cli/artifact.py)
writes Theia’s CBOM directly. A missing QuScore in that inventory is
expected. To review a negotiated group, use the native report and
[follow the probe that recorded it](assessment.md#evidence-and-findings).

| Component | Responsibility | What crosses the boundary |
| --- | --- | --- |
| [CLI](../../src/qureddy/cli/main.py) | Parse the command, validate the target and select a handler. | A typed target, collection options and a timeout |
| [Collectors](../reference/scan-contract.md) | Match TLS, SSH and IKE sources to a registered capability and tool policy. | A scanner that can handle the source |
| [Scanners](../../src/qureddy/scanners/) | Run protocol checks or parse local evidence, then apply the rules for that subject. | A native result or Theia inventory |
| [Core](../../src/qureddy/core/models.py) | Define identities, evidence links, rule metadata and valid scoring scopes. | The models and checks shared by scanners and writers |
| [Report writers](../../src/qureddy/output/) | Select fields from a result and serialize them for each consumer. | Terminal output, a stream or files for the CLI to publish |

## Entry points

The [CLI](application-deep-dive.md#command-handlers-and-packages) validates
the command and selects a handler. Native handlers pass a `ScanResult` to
the renderer. The artifact handler passes the inventory returned by the
adapter straight to the output destination.

The optional [Model Context Protocol server](../../src/qureddy/mcp/_server.py) is
a second entry point. It registers `scan_tls` and `scan_ssh`, calls the
scanner classes directly and returns structured data to the caller.
The CLI owns file selection and bundle publication.

## Dependency direction

The [package import contract](../../pyproject.toml) orders four layers
as `cli → output → scanners → core`. Each layer can import lower layers.
At runtime the CLI can call a scanner first and a writer second. Both
share the model in `core`. This lets a writer change its layout
independently of the collection code.

The [collector interface](application-deep-dive.md#collection-contracts-and-registry)
defines how a source reaches a scanner. The [result model](data-model.md)
defines what passes from the scanner to the caller.

## Runtime boundaries

| Boundary | What leaves QuReddy | What comes back |
| --- | --- | --- |
| Local inputs | A reader opens a path or consumes standard input. | Captured observations or file contents for parsing |
| Network | A scanner exchanges protocol messages with an endpoint or queries a provider. | A response, an observed failure or incomplete coverage |
| Local measurement tool | The scanner starts a process with a target and probe options. | Output to parse, tool identity and an exit status |
| [Artifact adapter](../../src/qureddy/scanners/artifact/adapter.py) | Theia receives a directory path or image reference. | CycloneDX bytes checked by the adapter |
| [Document converter](../../src/qureddy/output/document.py) | A local process receives a CBOM on standard input. | HTML or PDF bytes |

The input sets the scope of the claim. A file on disk proves that a
component was present in that inventory. Establishing that a running
service used it requires an observation of the service. See the
[scope table](../reference/scan-scope.md#scan-types-and-scoring-scope) for each command.

## Result ownership

| Stage | Owner | Invariant |
| --- | --- | --- |
| [Collection](application-deep-dive.md) | Scanner or adapter | A partial measurement retains its coverage and reason. |
| [Identity](scan-identity.md) | Core identity helpers | References follow an observation when its temporary ID changes. |
| [Assessment](assessment.md) | Scanner and core policy | A verdict describes the subject and evidence used to compute it. |
| [Publication](report-publication.md) | CLI and report writers | Each requested format reads the same native result. |

[Architecture index](README.md) · [Trace dispatch](application-deep-dive.md) · [Scanner contract](../reference/scan-contract.md)
