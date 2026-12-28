# Scanner contract

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Architecture contract](https://img.shields.io/badge/QuReddy-architecture%20contract-8250df?style=flat-square)](https://github.com/BreachSAFE/qureddy/blob/main/docs/reference/scan-contract.md)

TLS, SSH and IKE use `ScanSource` to select a collector. The CLI then calls
`scan()` with the parsed `ScanTarget` and receives a `ScanResult`. The
separate `collect()` method accepts a source and returns a `CollectionResult`.

## Contents

1. [Endpoint commands](#1-endpoint-commands)
2. [Registry selection](#2-registry-selection)
3. [Collection results](#3-collection-results)
4. [Commands outside the registry](#4-commands-outside-the-registry)
5. [Contract tests](#5-contract-tests)

## 1. Endpoint commands

Each endpoint command builds a registry with one configured collector.
The CLI keeps the original parsed target for execution, including options
such as the TLS server name.

[![The CLI selects a collector using the source descriptor. It passes the parsed target and timeout to scan. The collector returns the scan result used for all requested reports.](../diagrams/reference/endpoint-dispatch.svg)](../diagrams/reference/endpoint-dispatch.svg)

<details>
<summary>Endpoint selection and execution in the CLI</summary>

```mermaid
sequenceDiagram
    accTitle: Endpoint selection and execution in the CLI
    accDescr: The CLI selects a collector using the source descriptor. It passes the parsed target and timeout to scan. The collector returns the scan result used for all requested reports.
    participant CLI
    participant R as Registry
    participant C as Collector
    participant O as Reports
    CLI->>R: select_scanner(source)
    R-->>CLI: ScanCollector
    CLI->>C: scan(target, timeout_seconds=timeout)
    C-->>CLI: ScanResult
    CLI->>O: Render requested formats
```

</details>

| Command | Selected collector | Execution |
| --- | --- | --- |
| [TLS](../../src/qureddy/cli/scan.py) | `NativeTLSCollector` | Delegates to the configured `TLSScanner`. |
| [SSH](../../src/qureddy/cli/ssh.py) | `NativeSSHCollector` | Delegates to `SSHScanner`. The CLI handles SSH probe errors in `_run_ssh_probe`. |
| [IKE](../../src/qureddy/cli/ike.py) | `IKEScanner` | Combines `IkeProbeResult` records from [the adapter](../../src/qureddy/scanners/ike/adapter.py) across probe modes into one scan. |

TLS and IKE use [`_execute_scan`](../../src/qureddy/cli/_execute.py).
The CLI maps execution failures to [exit codes](exit-codes.md). When a
report is available, [the renderer](../../src/qureddy/cli/_render.py)
reads the same result for every requested format.

## 2. Registry selection

[`CollectorRegistry`](../../src/qureddy/core/registry.py) selects a collector
without running a probe. The [protocol definitions](../../src/qureddy/core/contracts.py)
distinguish a collector that implements `collect()` from a `ScanCollector`,
which also implements `scan()` and supplies `scanner_name`.

- `register()` rejects a duplicate collector name with `ValueError`.
- `select()` maps the source kind or endpoint protocol
  to a capability. It returns the first registered match allowed by the
  tool policy. `AUTO` imposes no name filter. `NATIVE` requires a
  `native-` prefix. Other policies require an exact name match.
- `select_scanner()` checks the selected object against `ScanCollector`.
  An incompatible first match raises `CollectorSelectionError`, even if a
  later match could run. An unsupported source or an empty candidate list
  also raises `CollectorSelectionError`.

## 3. Collection results

When a caller invokes `collect(source, *, timeout_seconds)`, the
[native collectors](../../src/qureddy/collectors/native.py) and the
[IKE collector](../../src/qureddy/scanners/ike/scanner.py) check the source
kind and protocol before parsing the locator. A mismatch returns
`UNSUPPORTED` without calling the scanner. For a valid endpoint, the
collector parses the locator, calls `scan()` and wraps the returned result.

A `CollectionResult` identifies the collector and its version. Its constructor
requires exactly one of these fields to have a value.

| Field | Value |
| --- | --- |
| `scan_result` | A [`ScanResult`](../../src/qureddy/core/models.py) containing the evidence, findings, coverage and summary. |
| `artifact_cbom` | CycloneDX document bytes from an artifact scan. |
| `failure` | A `CollectionFailure` with a kind, message and retryable flag. |

The `authoritative_result` property returns `scan_result` and is `None` for
the other two outcomes. A scan with incomplete coverage can still carry a
`scan_result`. Its observations remain available for review.

## 4. Commands outside the registry

| Command | Entry point and result |
| --- | --- |
| [Certificate](../../src/qureddy/cli/cert.py) | `scan_certificates()` reads local files and returns a `ScanResult`. |
| [Wallet](../../src/qureddy/cli/wallet.py) | `_execute_scan` calls `WalletScanner.scan()` directly. |
| [DNS](../../src/qureddy/scanners/dns/report.py) | `check_dns()` queries a domain. `import_dns()` builds the same result type from a saved snapshot with zero network attempts. |
| [Email](../../src/qureddy/cli/email.py) | The input selects `check_publisher()`, `check_inbox()`, `check_submission()` or `import_email()`. Each returns a `ScanResult`. |
| [Directory and image](../../src/qureddy/cli/artifact.py) | `CbomkitTheiaAdapter.run()` returns a `CollectionResult`. On success the CLI writes `artifact_cbom` directly to stdout or the `--output` file. |

DNS and email reuse [DNS observations](../architecture/dns-evidence.md)
and assess them separately. See [architecture](../explanation/architecture.md)
for the scope of each scan and the [application deep dive](../architecture/application-deep-dive.md)
for the call paths.

## 5. Contract tests

| Behavior | Test source |
| --- | --- |
| Selection order, tool policy and scanner compatibility | [Registry](../../tests/test_registry.py) |
| One payload per collection result | [Contracts](../../tests/test_contracts.py) |
| Parsed target, timeout forwarding and unsupported sources | [Native collectors](../../tests/test_native_collectors.py) |
| Mode observations and aggregate IKE scan | [IKE adapter](../../tests/test_ike_adapter.py) and [IKE scanner](../../tests/test_ike_scanner.py) |
| Direct CBOM output and file bytes | [Artifact CLI](../../tests/test_artifact_cli.py) |
