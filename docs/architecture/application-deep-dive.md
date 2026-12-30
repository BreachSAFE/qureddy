<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Application dispatch and collection

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](README.md)

The [scanner and service map](README.md#scanner-and-service-map) shows
two routes to a CycloneDX inventory. Follow `scan tls` through the native
assessment and report writers, then compare the `scan image` handler
that returns Theia’s inventory directly.

## Contents

1. [Command handlers and packages](#command-handlers-and-packages)
2. [Runtime call graph](#runtime-call-graph)
3. [Collection contracts and registry](#collection-contracts-and-registry)
4. [Failure boundaries](#failure-boundaries)

## Command handlers and packages

The installed entry point is [`qureddy.cli:main`](../../src/qureddy/cli/main.py).
Importing [`cli/__init__.py`](../../src/qureddy/cli/__init__.py) registers
the commands on Typer's `scan_app`. Follow each handler to the code that collects evidence.

| `qureddy scan` | Command handler | Where to look next |
| --- | --- | --- |
| `tls` | [`scan_tls`](../../src/qureddy/cli/scan.py) | [`_run_tls_scan`](../../src/qureddy/scanners/tls/scanner.py) checks OpenSSL capabilities |
| `ssh` | [`scan_ssh_cmd`](../../src/qureddy/cli/ssh.py) | [`read_kexinit_offer`](../../src/qureddy/scanners/ssh/probe.py) reads the server's proposals |
| `ike` | [`scan_ike_cmd`](../../src/qureddy/cli/ike.py) | [`_probe_plan`](../../src/qureddy/scanners/ike/scanner.py) chooses transports and modes |
| `cert` | [`scan_cert_cmd`](../../src/qureddy/cli/cert.py) | [`scan_certificates`](../../src/qureddy/scanners/cert/scanner.py) parses local files |
| `wallet` | [`scan_wallet_cmd`](../../src/qureddy/cli/wallet.py) | [`scan_wallet`](../../src/qureddy/scanners/wallet/scanner.py) dispatches by chain |
| `dns` | [`scan_dns_cmd`](../../src/qureddy/cli/dns.py) | [`check_dns` and `import_dns`](../../src/qureddy/scanners/dns/report.py) separate live and saved records |
| `email` | [`scan_email_cmd`](../../src/qureddy/cli/email.py) | [`smtp_target` and `resolve_input`](../../src/qureddy/scanners/email/detect.py) identify the source |
| `dir` | [`scan_directory`](../../src/qureddy/cli/artifact.py) | [`_validate_directory_reference`](../../src/qureddy/scanners/artifact/adapter.py) checks a local path |
| `image` | [`scan_image`](../../src/qureddy/cli/artifact.py) | [`_validate_image_reference`](../../src/qureddy/scanners/artifact/adapter.py) checks an OCI reference |

## Runtime call graph

[`_RootGroup.parse_args`](../../src/qureddy/cli/main.py) resolves command
shortcuts before Typer dispatches to a handler. The [CLI reference](../reference/cli.md)
lists the accepted inputs.

The [system diagram](architecture.md#components-and-data-flow) shows
where the CLI hands a native result to its writers. For TLS, SSH and IKE
the registry first selects a collector using a source descriptor.

[![The registry uses the source to select a collector. The CLI passes the parsed target and timeout to scan and renders the returned ScanResult.](../diagrams/reference/endpoint-dispatch.svg)](../diagrams/reference/endpoint-dispatch.svg)

The separate
[MCP entry point](../../src/qureddy/mcp/_server.py) calls the TLS or SSH
scanner directly and returns the result as structured data.

TLS, IKE and wallet use [`_execute_scan`](../../src/qureddy/cli/_execute.py).
It calls `scanner.scan` and returns a result and exit code. For TLS,
[`NativeTLSCollector`](../../src/qureddy/collectors/native.py) forwards the
parsed target and timeout to [`TLSScanner.scan`](../../src/qureddy/scanners/tls/scanner.py).
SSH handles exceptions in [`_run_ssh_probe`](../../src/qureddy/cli/ssh.py).
Certificate, DNS and email handlers call their own report builders.
All seven handlers pass the result to [`_render`](../../src/qureddy/cli/_render.py).
For a native CBOM the [writer](../../src/qureddy/output/cbom.py) uses that
result to link [findings to observations](../reference/cbom.md#7-findings-evidence-and-verdicts).

For `dir` and `image`, [`_scan_artifact`](../../src/qureddy/cli/artifact.py)
calls [`CbomkitTheiaAdapter.run`](../../src/qureddy/scanners/artifact/adapter.py).
The adapter checks the returned JSON for a CycloneDX document. `--output`
writes `CollectionResult.artifact_cbom` byte for byte. Standard output adds
a trailing newline if needed. These commands bypass scoring and bundling.

## Collection contracts and registry

The [registry](../../src/qureddy/core/registry.py) matches a
[`ScanSource`](../../src/qureddy/core/contracts.py) against capabilities
and tool policy in registration order. `select_scanner` also checks that
the chosen collector implements `ScanCollector`.

| Interface | Return value | Where it matters |
| --- | --- | --- |
| `Scanner.scan` | `ScanResult` | Native endpoint handlers call `scan` on the selected implementation. |
| `Collector.collect` | `CollectionResult` | A caller with a source descriptor can request a typed collection outcome. |
| `ToolAdapter.run` | `CollectionResult` | The artifact handler retrieves inventory bytes or a typed failure. |

[`CollectionResult`](../../src/qureddy/core/contracts.py) requires exactly one
of `scan_result`, `artifact_cbom` or `failure`. This distinction matters
when tracing a missing report. Only a native result reaches the
[report writers](report-publication.md).

## Failure boundaries

A handler can reject input before collection, receive a result containing
partial evidence, or fail while publishing a completed result. The command’s
[exit code](../reference/cli/diagnostics.md#process-status) and the result’s
[coverage](assessment.md#coverage-and-failure-handling) describe different stages.
For example, a failed optional measurement can leave other observations
usable. A failed writer can leave the measurements complete and the bundle
unpublished.

[Scanner implementation guides](../engineering/README.md#development) · [Assessment](assessment.md) · [Publication](report-publication.md)
