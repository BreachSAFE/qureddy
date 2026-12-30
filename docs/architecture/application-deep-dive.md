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

Start at the command handler to trace a scan. The handler selects the implementation and decides what happens to its return value.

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

TLS, IKE and wallet use [`_execute_scan`](../../src/qureddy/cli/_execute.py).
It calls `scanner.scan` and returns a result and exit code. For TLS,
[`NativeTLSCollector`](../../src/qureddy/collectors/native.py) forwards the
parsed target and timeout to [`TLSScanner.scan`](../../src/qureddy/scanners/tls/scanner.py).
SSH handles exceptions in [`_run_ssh_probe`](../../src/qureddy/cli/ssh.py).
Certificate, DNS and email handlers call their own report builders.
All seven handlers pass the result to [`_render`](../../src/qureddy/cli/_render.py).

For `dir` and `image`, [`_scan_artifact`](../../src/qureddy/cli/artifact.py)
calls [`CbomkitTheiaAdapter.run`](../../src/qureddy/scanners/artifact/adapter.py).
The adapter checks the returned JSON for a CycloneDX document. `--output`
writes `CollectionResult.artifact_cbom` byte for byte. Standard output adds
a trailing newline if needed. These commands bypass scoring and bundling.

<details>
<summary>Trace the calls between packages in Mermaid</summary>

```mermaid
flowchart TD
    accTitle: QuReddy packages and the two report paths
    accDescr: The CLI routes native scans to scanners. Shared core code supplies identities and registry guidance. Scanners return a ScanResult to the CLI for rendering. Directory and image commands write Theia's CBOM directly.
    CLI["cli/main.py<br/>Route the command"]:::focus
    CLI -->|Native scan| Scan["scanners/<br/>Collect and assess evidence"]
    Data["data/registry.json"] --> Rules["core/rules.py<br/>Merge guidance"]
    Rules -->|Rule metadata| Result["core/models.py<br/>ScanResult"]:::focus
    IDs["core/ids.py"] -->|Assign IDs and link evidence| Result
    Scan -->|Assemble| Result
    Result -->|Return to CLI| Render["cli/_render.py<br/>Dispatch requested formats"]
    Render -->|Same result| Reports["output/<br/>Render each report"]:::result
    CLI --> Dir["scan dir"]
    CLI --> Image["scan image"]
    Dir --> Adapter["scanners/artifact/adapter.py<br/>Run Theia"]
    Image --> Adapter
    Adapter -->|artifact_cbom| Inventory["cli/artifact.py<br/>Write the CBOM"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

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
[exit code](../reference/exit-codes.md) and the result’s
[coverage](assessment.md#coverage-and-failure-handling) describe different stages.
For example, a failed optional measurement can leave other observations
usable. A failed writer can leave the measurements complete and the bundle
unpublished.

[Scanner implementation guides](../engineering/README.md#development) · [Assessment](assessment.md) · [Publication](report-publication.md)
