<!-- SPDX-FileCopyrightText: 2026 BreachSAFE -->
<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# Host integration reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

A host application should record the process exit code, report validity
and observed readiness separately. A failed scan can still produce useful
evidence. A successful command can report a vulnerable endpoint.

## Contents

1. [Execution boundary](#1-execution-boundary)
2. [Command shape](#2-command-shape)
3. [Artifact and streams](#3-artifact-and-streams)
4. [Exit-code contract](#4-exit-code-contract)
5. [CBOM validation and posture](#5-cbom-validation-and-posture)
6. [Inventory and compliance](#6-inventory-and-compliance)
7. [Related documentation](#7-related-documentation)

## 1. Execution boundary

Start the [CLI](cli.md) with an argument array. Pass each option and
value separately. Keep the process status and its output together, even
when a wrapper reports an error. A TLS `--timeout` applies per probe, so
the total process duration can exceed that value.

## 2. Command shape

Each array describes a separate invocation. Replace the examples with
authorized targets.

```json
[
  ["qureddy", "scan", "tls", "www.example.org:443", "--format", "cbom"],
  ["qureddy", "scan", "ssh", "ssh.example.org:22", "--format", "json"],
  ["qureddy", "scan", "ike", "vpn.example.org", "--format", "cbom"]
]
```

## 3. Artifact and streams

| Request | Where the host reads the result |
| --- | --- |
| One `--format json` or `--format cbom` | Capture stdout as one candidate JSON document. Keep stderr separate for diagnostics. |
| One format with `--output FILE` | Read the requested file. Use a fresh path so an earlier report cannot be mistaken for the current run. |
| `--output-dir DIR` | Read the [bundle](../../README.md#5-output-formats-defectdojo-and-cboms) from a fresh directory. QuReddy publishes `manifest.json` last. Check the listed sizes and SHA-256 digests before import. |

## 4. Exit-code contract

[![The host captures both streams and records the exit status. It checks for report bytes before parsing. A missing or invalid report leaves the assessment unavailable.](../diagrams/reference/host-capture.svg)](../diagrams/reference/host-capture.svg)

<details>
<summary>Handling a machine report from the CLI</summary>

```mermaid
sequenceDiagram
    accTitle: Handling a machine report from the CLI
    accDescr: The host captures both streams and records the exit status. It checks for report bytes before parsing. A missing or invalid report leaves the assessment unavailable.
    participant H as Host
    participant Q as QuReddy
    H->>Q: Request one JSON or CBOM report
    Q-->>H: Separate stdout and stderr streams
    Q-->>H: Process exit code
    H->>H: Save status and check stdout
    alt Empty stdout
        H->>H: Mark report unavailable
    else Report bytes present
        H->>H: Parse and validate the requested format
        opt Valid QuReddy report
            H->>H: Record coverage and readiness
        end
    end
```

</details>

- **Exit 0** means the command succeeded. In single-document mode, empty
  output or a malformed document is an import error.
- **Nonzero exit** means the command failed. Keep the original
  [exit code](exit-codes.md) even if a valid report is available. A
  target failure can yield a report, while invalid arguments can leave
  stdout empty.
- **No usable document** leaves the assessment unavailable. Retain
  sanitized diagnostics and skip posture evaluation.

## 5. CBOM validation and posture

Check the [CycloneDX document](cbom.md) against its declared schema.
For native QuReddy scans, read each `value` by `name` in
`metadata.properties[]`. Preserve repeated entries.

| Property | Meaning |
| --- | --- |
| `qureddy:scan.id` | Run identifier. `--deterministic` omits it. |
| `qureddy:scan.status` | Scanner outcome. IKE can report `no_response` or `rejected` on exit 0. |
| `qureddy:scan.failure_category` | Diagnostic category when available. |
| `qureddy:scan.coverage` | One JSON-encoded value per coverage record. Inspect each scope and state. |
| `qureddy:scan.readiness` | Assessment for the observed scope. Keep `unknown` and `not_applicable` distinct. |

A schema-valid document can report `quantum_vulnerable`. To review a
finding's supporting observations, use [native JSON](json-schema.md)
from the same bundle and follow `findings[].evidence_ids`.

<a id="6-oss-and-enterprise-boundary"></a>

## 6. Inventory and compliance

`scan dir` and `scan image` return a [Theia inventory](scan-contract.md#4-commands-outside-the-registry)
without a QuReddy assessment. Import it as a CycloneDX document. Any OSCAL
conversion or compliance decision belongs to downstream tooling.

## 7. Related documentation

- [Handle scan results in CI](../how-to/json-output-for-ci.md)
- [Match findings across runs](../architecture/scan-identity.md)
- [Run QuReddy with a GUI](../how-to/run-with-a-gui.md)
