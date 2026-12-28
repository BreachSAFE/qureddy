<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# Architecture

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

[![Diátaxis explanation](https://img.shields.io/badge/Di%C3%A1taxis-explanation-8250df?style=flat-square)](https://diataxis.fr/explanation/)

This page traces TLS, SSH and IKE through one typed result model. The TLS path
uses local OpenSSL subprocesses, SSH uses a direct socket, and IKE uses a bounded
stock `ike-scan` adapter. Rich, JSON, JSONL, and CycloneDX renderers consume the
same `ScanResult` and do not perform collection. `--output-dir` executes one scan
and saves the [standard bundle and any additional formats](../../README.md#5-output-formats-defectdojo-and-cboms).

## Contents

1. [Component map](#1-component-map)
2. [Dependency direction](#2-dependency-direction)
3. [TLS scan flow](#3-tls-scan-flow)
4. [SSH and IKE scan flows](#4-ssh-and-ike-scan-flows)
5. [Output flow](#5-output-flow)
6. [Evidence boundary](#6-evidence-boundary)
7. [Failure routing](#7-failure-routing)
8. [Related documentation](#8-related-documentation)
9. [Runtime topology](#9-runtime-topology)
10. [Canonical result model](#10-canonical-result-model)
11. [Collector and tool-adapter boundary](#11-collector-and-tool-adapter-boundary)
12. [Partial-failure state machine](#12-partial-failure-state-machine)
13. [Test coverage architecture](#13-test-coverage-architecture)
14. [EnXemble integration](#14-enxemble-integration)

## 1. Component map

```mermaid
flowchart TD
    accTitle: Endpoint scan modules under src/qureddy
    accDescr: CLI commands use the core contracts and registry. The TLS, SSH and IKE scanners share asset and summary code. Each renderer reads the same result model.
    Main["src/qureddy/cli/main.py"]:::focus --> Commands["cli/scan.py, ssh.py, ike.py"]
    Commands --> Input["core/targets.py<br/>contracts.py"]
    Commands --> Run["cli/_execute.py<br/>_errors.py"]
    Input --> Registry["core/registry.py"]
    Run --> Registry
    Registry --> Native["collectors/native.py"]
    Native --> TLS["scanners/tls/scanner.py"]
    Native --> SSH["scanners/ssh/scanner.py"]
    Registry --> IKE["scanners/ike/scanner.py"]
    TLS --> Probes["openssl_probe/<br/>legacy_probe.py<br/>cert_probe.py"]
    Probes --> Rules["parse.py, _summary.py<br/>core/policy.py, retry.py"]
    Probes -->|Certificate| Cert["core/certificate.py"]
    SSH --> Socket["probe.py<br/>classify.py"]
    IKE --> Adapter["adapter.py<br/>classify.py"]
    Adapter --> Tool["execution.py<br/>parser.py"]
    Rules --> Shared["scanners/common/<br/>assets.py, rollup.py"]
    Socket --> Shared
    Tool --> Shared
    Shared --> Model["core/models.py<br/>status.py"]:::result
    Model --> Render["cli/_render.py"]
    Render --> Rich["output/rich4/"]
    Render --> JSON["output/json.py<br/>jsonl.py"]
    Render --> CBOM["output/cbom.py"]
    CBOM --> Checks["output/cbom_semantics.py"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## 2. Dependency direction

The dependency direction is:

```text
CLI orchestration
    -> target parsing and scanner selection
    -> TLS, SSH, or IKE collection
    -> typed evidence and findings
    -> Rich, JSON, or CBOM rendering
```

`core` owns shared types, target invariants, retry configuration, status, and
policy. `scanners/common/` owns the cross-protocol readiness/severity rollup and
the stable endpoint-asset builder used by both scanners. Scanner modules produce
`ScanResult`; output modules read that result and write to a caller-supplied
stream. Protocol adapters own protocol vocabulary; shared policy and outputs
consume canonical models and neutral semantic facts. Remaining legacy
output-to-TLS helper imports are tracked in #462 and are not a pattern for new
code.

Renderers do not open sockets, run OpenSSL, or refetch certificates. CBOM uses
the certificate observation captured during the TLS scan.

## 3. TLS scan flow

```mermaid
sequenceDiagram
    accTitle: TLS collection and evaluation
    accDescr: The CLI parses the target. The TLS scanner checks local OpenSSL capabilities, runs separate probes, and passes observations and failures to policy evaluation before rendering.
    participant C as CLI
    participant S as TLS scanner
    participant O as OpenSSL probes
    participant P as Policy
    C->>C: Parse target and SNI
    C->>S: Normalized ScanTarget
    S->>O: Check local OpenSSL
    O-->>S: Dependency evidence
    S->>O: TLS 1.3 hybrid probe
    S->>O: TLS 1.3 classical control
    S->>O: Legacy protocol sweep
    S->>O: Leaf certificate probe
    O-->>S: Parsed observations<br/>and typed failures
    S->>P: Classify and summarize
    P-->>S: Findings and ScanSummary
    S-->>C: ScanResult
    C->>C: Render selected format
```

Every OpenSSL invocation uses an argument vector, an explicit timeout, and
captured streams. Capability inspection happens before target handshakes.
Failures remain typed as local dependency, target, TLS, or parse categories.

The TLS scan can contain partial evidence. Certificate collection, forced key
exchange probes, and legacy protocol probes are separate operations. One
successful operation does not erase another operation's failure.

## 4. SSH and IKE scan flows

### SSH

```mermaid
sequenceDiagram
    accTitle: SSH and SFTP offer collection
    accDescr: The socket probe reads the server identification and KEXINIT offer. The scanner classifies the advertised exchange methods and host keys before the CLI renders the result.
    participant C as CLI
    participant S as SSH scanner
    participant P as Socket probe
    participant R as Renderer
    C->>C: Parse SSH or SFTP target
    C->>S: Normalized ScanTarget
    S->>P: Connect with timeout
    P-->>S: Server identification<br/>and KEXINIT offer
    S->>S: Classify key exchanges<br/>and host keys
    S-->>C: ScanResult
    C->>R: Render selected format
```

The probe does not authenticate, invoke an SSH client, open a channel, or
modify the endpoint. It reads the cleartext offer and closes the socket.

### IKE

```mermaid
sequenceDiagram
    accTitle: IKE discovery through an external process
    accDescr: The scanner requests bounded probes. The adapter parses untrusted tool output and returns evidence and failures for the scanner to classify.
    participant C as CLI
    participant S as IKEScanner
    participant A as IkeScanAdapter
    participant P as Stock ike-scan
    C->>C: Parse IKE endpoint
    C->>S: Normalized ScanTarget
    S->>A: Bounded probes<br/>by mode and port
    A->>P: Start process with<br/>argument vector
    P-->>A: Untrusted stdout<br/>and exit status
    A->>A: Parse and normalize
    A-->>S: Evidence and<br/>typed failures
    S->>S: Classify and summarize
    S-->>C: ScanResult
    C->>C: Render selected format
```

The stock backend is discovery, not authenticated negotiation. It reports
responder modes, transform identifiers, explicit NOTIFY responses, and bounded
process provenance. It does not establish IKE_AUTH, peer identity, Child-SA
creation, RFC 9370 additional key exchange, or an installed SA. The detailed
decision is in the [IKE backend ADR](../architecture/ike-scan-backend-adr.md).

## 5. Output flow

```mermaid
flowchart TD
    accTitle: Report and diagnostic streams
    accDescr: By default a single Rich, JSON, JSONL or CBOM report goes to standard output. CBOM includes semantic checks. Diagnostics use standard error.
    Source["ScanResult"]:::focus --> Rich["Rich"]
    Source --> JSON["JSON or JSONL"]
    Source --> CBOM["CycloneDX 1.7"]
    CBOM --> Checks["Semantic validation"]
    Rich --> Output["stdout"]:::result
    JSON --> Output
    Checks --> Output
    Logs["Diagnostics"] --> Errors["stderr"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

Standard output contains the selected result format. Diagnostic logs and
operator hints use standard error.

JSON and CBOM default to quiet logging. Successful machine scans without an
explicit verbosity flag leave standard error empty. Typed failure paths still
emit a structured document. The CLI suppresses its courtesy hint when the
operating system has merged standard error into standard output, preserving
one parseable default machine stream.

Explicit verbosity requests diagnostics. A caller that requests `-v`, `-vv`,
or `-vvv` must keep the streams separate.

## 6. Evidence boundary

Raw network and subprocess text crosses a parser boundary before it becomes
typed evidence. Findings reference that evidence. The summary rolls findings
and failures up without replacing their source records.

The local OpenSSL dependency is collector provenance. It is never remote
implementation identity. CycloneDX represents the endpoint as the metadata
root, local tools under metadata tool provenance, and positively observed
cryptographic assets as components provided by the endpoint.

## 7. Failure routing

| Failure class | Scanner | Exit | Retry |
| --- | --- | --- | --- |
| Local OpenSSL capability | TLS | `3` | never |
| Target connection or silence | TLS, SSH, and IKE | `2` for target failure; IKE silence is a completed unknown result | TLS allowlist only |
| TLS handshake or middlebox | TLS | `2` | selected allowlist categories |
| Parse failure | TLS, SSH, and IKE | `2` | TLS `parse_no_group` only |
| Usage or target syntax | TLS, SSH, and IKE | `4` | never |
| Local stock `ike-scan` dependency | IKE | `3` | never |
| Unhandled internal error | process | `70` | never |

The exact categories and retry state machine are documented in the
[failure category reference](../reference/failure-categories.md).

## 8. Related documentation

- [JSON output](../reference/json-schema.md)
- [CycloneDX CBOM output](../reference/cbom.md)
- [CLI reference](../reference/cli.md)
- [Contributor coding rules](../contributors/coding-rules.md)

## 9. Runtime topology

The process has one orchestration path. Format selection changes serialization,
not collection or policy evaluation.

```mermaid
flowchart TD
    accTitle: How an endpoint scan reaches its reports
    accDescr: The CLI validates the target and options. The registry selects a collector for acquisition. The canonical result carries the shared assessment into each report format.
    User["Operator or CI"] --> CLI["qureddy scan<br/>tls, ssh or ike"]:::focus
    CLI --> Validate["Validate target, policy<br/>and retry options"]
    Validate --> Source["ScanSource<br/>Kind, locator and protocol"]
    subgraph Acquisition["Acquisition boundary"]
        Source --> Registry["CollectorRegistry<br/>Select by capability"]
        Registry --> TLS["TLS<br/>OpenSSL probes"]
        Registry --> SSH["SSH<br/>Native socket"]
        Registry --> IKE["IKE<br/>Bounded ike-scan"]
        Registry -.-> Future["Extension point<br/>PKI or static inventory"]
    end
    TLS --> Collected["CollectionResult"]
    SSH --> Collected
    IKE --> Collected
    Future -.-> Collected
    Collected --> Data["Observations, findings,<br/>failures and provenance"]
    Data --> Policy["Semantic policy<br/>Severity, readiness and HNDL"]
    Policy --> Canonical["Canonical ScanResult"]:::result
    Canonical --> Text["Rich terminal"]
    Canonical --> Machine["JSON and JSONL"]
    Canonical --> Inventory["CycloneDX CBOM"]
    Canonical --> Bundle["--output-dir bundle"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

The acquisition boundary is the only layer allowed to open a socket or execute
a native tool. Policy has no transport dependency. Renderers have no scanner
dependency. This keeps a new source or output from multiplying scan paths.

## 10. Canonical result model

The [generated data-model reference](../architecture/data-model.md) inventories every source
class and enum, plus relationships represented by class-level type annotations. The generator's
CI check keeps that inventory synchronized with `src/qureddy`.

| Model | Owns | Does not own |
| --- | --- | --- |
| `ScanSource` | validated source kind, locator, optional protocol, metadata | sockets, subprocesses, rendered text |
| `CollectionResult` | evidence, findings, typed failure, acquisition provenance, optional canonical result | final wording, output formatting |
| `ScanResult` | normalized findings, summary, evidence references | network calls, tool invocation |
| output projection | serialization and presentation | protocol classification or retries |

The same finding identity and evidence reference flow through Rich, JSON,
JSONL, and CBOM. A projection may omit presentation-only fields, but it must
not invent a new readiness or severity calculation.

## 11. Collector and tool-adapter boundary

```mermaid
flowchart TD
    accTitle: Collector and external tool boundaries
    accDescr: The registry selects a collector. TLS uses OpenSSL, SSH reads the socket directly and IKE delegates to ike-scan. Each path normalizes observations into the same result contract.
    Registry["CollectorRegistry"]:::focus --> TLS["NativeTLSCollector"]
    Registry --> SSH["NativeSSHCollector"]
    Registry --> IKE["IKEScanner"]
    TLS --> TLSScan["TLSScanner"]
    SSH --> SSHScan["SSHScanner"]
    IKE --> Adapter["IkeScanAdapter"]
    TLSScan --> OpenSSL["OpenSSL"]
    SSHScan --> Socket["Native socket"]
    Adapter --> Tool["Stock ike-scan"]
    OpenSSL --> Normalize["Normalize observations"]
    Socket --> Normalize
    Tool --> Normalize
    Contract["ToolAdapter protocol"] -.->|Defines tool result| Result
    Normalize --> Result["CollectionResult"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

An external tool is an acquisition implementation, not a second scanner
contract. The adapter records command identity, version, arguments policy,
exit status, timeout, and parsed observations in provenance. Tool output is
untrusted input and crosses the same parser boundary as native probe output.

Adding a tool therefore changes one collector and its tests. A protocol command
may select that collector, but it does not add a second policy engine or renderer.

## 12. Partial-failure state machine

```mermaid
stateDiagram-v2
    accTitle: How partial and complete scans reach the renderer
    accDescr: A failed probe can trigger a retry or leave the scan partial. Successful evidence survives. Both complete and partial scans proceed to evaluation and rendering.
    [*] --> Validated
    Validated --> Collecting
    Collecting --> EvidenceAdded: probe succeeds
    Collecting --> RetryableFailure: typed retry category
    RetryableFailure --> Collecting: retry budget remains
    RetryableFailure --> Partial: budget exhausted
    Collecting --> Partial: independent probe fails
    EvidenceAdded --> Collecting: probes remain
    EvidenceAdded --> Complete: all required probes finish
    Partial --> Evaluated
    Complete --> Evaluated
    Evaluated --> Rendered
    Rendered --> [*]
```

`Partial` is a valid result state. It preserves successful evidence and the
typed failures that explain missing evidence. A failed optional probe cannot
erase an earlier observation, and a successful probe cannot imply that an
unrun probe passed. Exit status, summary wording, and machine output derive
from the same failure records.

## 13. Test coverage architecture

```mermaid
flowchart TD
    accTitle: How collector tests support the release gate
    accDescr: Contract and parser tests cover individual components. Integration tests cover the CLI, live endpoints and output parity. Quality gates precede release checks.
    Contracts["Contracts<br/>Registry, models<br/>and typed failures"] --> Unit["Unit tests"]
    Scanners["Scanners<br/>Real parsers and<br/>probe fixtures"] --> Unit
    CLI["CLI subprocess<br/>Executable, exit<br/>codes and streams"] --> Integration["Integration tests"]
    Live["Live endpoints<br/>TLS, SSH and IKE"] --> Integration
    Parity["Report parity<br/>JSON, JSONL<br/>and CBOM"] --> Integration
    Unit --> Gates["Quality gates"]:::focus
    Integration --> Gates
    Gates --> Release["Release gate<br/>Wheel, image and attestation"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

The minimum acceptance path for a new collector is: contract tests, parser
fixtures, a real CLI subprocess test, output parity checks, and a live endpoint
pressure test where network access is available. A renderer-only change still
runs the canonical result and projection tests; it does not duplicate scanner
fixtures.

## 14. EnXemble integration

[BreachSAFE EnXemble](https://github.com/BreachSAFE) is the primary product consumer
of QuReddy. It runs the released container as a subprocess and imports the declared
artifact bundle. QuReddy remains responsible for endpoint collection, evidence, and
CycloneDX CBOM generation; EnXemble owns orchestration, persistence, and user-facing
workflow state.

```mermaid
sequenceDiagram
    accTitle: How EnXemble imports a QuReddy bundle
    accDescr: EnXemble pulls a pinned image and runs the CLI against a TLS or SSH endpoint. QuReddy writes a bundle. EnXemble stores the findings and CBOM evidence.
    participant E as EnXemble
    participant I as GHCR
    participant Q as QuReddy CLI
    participant T as TLS or SSH<br/>endpoint
    participant DB as Evidence<br/>store
    E->>I: Pull pinned<br/>QuReddy image
    E->>Q: Run TLS or SSH scan<br/>with --output-dir
    Q->>T: Collect evidence
    T-->>Q: Protocol responses
    Q->>Q: Record observations,<br/>findings and failures
    Q-->>E: Bundle with scan.json, scan.jsonl<br/>and scan.cdx.json
    E->>DB: Persist findings and CBOM evidence
```

The integration contract is file-based and process-isolated:

| Artifact | EnXemble use |
| --- | --- |
| `scan.jsonl` | stream findings into the ingestion pipeline |
| `scan.json` | retain complete scan evidence and summary |
| `scan.cdx.json` | pass the CycloneDX CBOM to downstream inventory and OSCAL tooling |
| `scan.rich.txt` | retain the canonical operator-readable identity, coverage, evidence, and traceability report |

EnXemble accepts exit code `0` for a complete scan and `2` for a target-level
failure when the bundle is still present. Exit codes `3`, `4`, and `70` remain
hard failures. This preserves QuReddy's failure contract at the integration
boundary.
