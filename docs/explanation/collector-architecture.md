# Collector architecture

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

[![Diátaxis explanation](https://img.shields.io/badge/Di%C3%A1taxis-explanation-8250df?style=flat-square)](https://diataxis.fr/explanation/)

This page explains the architectural principles and design decisions of the
QuReddy collector. It covers what the collector is responsible for, what it
delegates to other components, and why the boundaries exist where they do.

## Contents

1. [Collector scope](#1-collector-scope)
2. [Layered architecture](#2-layered-architecture)
3. [Adapter pattern](#3-adapter-pattern)
4. [Knowledge base design](#4-knowledge-base-design)
5. [Policy evaluation](#5-policy-evaluation)
6. [Output contract](#6-output-contract)
7. [Enterprise integration](#7-enterprise-integration)
8. [Comparison to alternatives](#8-comparison-to-alternatives)

## 1. Collector scope

A cryptographic collector has a specific, bounded responsibility. Understanding
what is in scope and out of scope prevents feature creep and maintains a clean
architecture.

### In scope

| Responsibility | Description |
| --- | --- |
| Probe execution | Send protocol handshakes, parse responses |
| Tool adapter lifecycle | Check presence, invoke, bound output, parse |
| Observation normalization | Raw names → canonical names |
| Multi-tool fusion | Union observations with provenance |
| Knowledge base lookup | Algorithm → primitive → NIST level |
| Policy evaluation (local) | Observations → findings → severity |
| CBOM assembly | Findings → CycloneDX 1.7 document |
| Failure typing | Categorize and propagate failures |
| Deterministic output | Same input → same CBOM |

### Out of scope

| Responsibility | Owner |
| --- | --- |
| Persistence / history | CRYSP, EnXemble |
| Multi-tenancy | Platform |
| User management / auth | Platform |
| Dashboards / UI | CRYSP |
| Workflow orchestration | QuKit, Platform |
| Regional routing | Platform |
| Webhooks / notifications | Platform |
| Audit log persistence | Platform |
| Rate limiting (tenant-level) | Platform |

### Deliverable

The collector produces one artifact: a **CycloneDX 1.7 CBOM** (Cryptographic
Bill of Materials). This is consumed by:

- **CRYSP**: Persistence, visualization, compliance reporting
- **EnXemble**: Enterprise orchestration and integration
- **QuKit MCP**: Model Context Protocol wrapper for AI agents

## 2. Layered architecture

The collector follows a ports-and-adapters (hexagonal) pattern with clear
layer boundaries.

```
┌─────────────────────────────────────────────────────────────────┐
│                           CLI Layer                              │
│   cli/main.py → cli/scan.py → cli/_execute.py → cli/_render.py  │
└─────────────────────────────────────────────┬───────────────────┘
                                              │
┌─────────────────────────────────────────────▼───────────────────┐
│                        Core Domain                               │
│                                                                  │
│   ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│   │  contracts  │  │   models    │  │   policy    │             │
│   │  (types)    │  │  (domain)   │  │  (rules)    │             │
│   └─────────────┘  └─────────────┘  └─────────────┘             │
│                                                                  │
└─────────────────────────────────────────────┬───────────────────┘
                                              │
┌─────────────────────────────────────────────▼───────────────────┐
│                       Scanner Layer                              │
│                                                                  │
│   ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│   │  tls/       │  │  ssh/       │  │  ike/       │             │
│   │  scanner.py │  │  scanner.py │  │  scanner.py │             │
│   └──────┬──────┘  └──────┬──────┘  └──────┬──────┘             │
│          │                │                │                     │
│   ┌──────▼──────┐  ┌──────▼──────┐  ┌──────▼──────┐             │
│   │  probes     │  │  probe.py   │  │  adapter.py │             │
│   │  + parsers  │  │  + classify │  │  + parser   │             │
│   └─────────────┘  └─────────────┘  └─────────────┘             │
│                                                                  │
└─────────────────────────────────────────────┬───────────────────┘
                                              │
┌─────────────────────────────────────────────▼───────────────────┐
│                       Output Layer                               │
│                                                                  │
│   ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│   │  cbom.py    │  │  json.py    │  │  rich4/     │             │
│   │  (CycloneDX)│  │  (JSON)     │  │  (terminal) │             │
│   └─────────────┘  └─────────────┘  └─────────────┘             │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Layer responsibilities

| Layer | Allowed dependencies | Responsibilities |
| --- | --- | --- |
| CLI | Core, Scanner, Output | Argument parsing, orchestration, error handling |
| Core | None (domain types only) | Contracts, models, policy rules |
| Scanner | Core, External tools | Protocol probing, evidence collection |
| Output | Core | Serialization, rendering |

### Key invariants

1. **Scanners do not import output modules.** Evidence flows up; rendering
   is a downstream concern.

2. **Output modules do not import scanners.** They consume the canonical
   `ScanResult` model, not protocol-specific types.

3. **Core has no external dependencies.** It defines the domain vocabulary
   without coupling to network, filesystem, or subprocess code.

## 3. Adapter pattern

External tools (OpenSSL, ike-scan, nmap, testssl) are wrapped in adapters that
enforce a consistent contract.

### Adapter protocol

```mermaid
sequenceDiagram
    accTitle: How a tool adapter returns evidence or a failure
    accDescr: An adapter checks the selected executable before a bounded run. It returns a typed failure when unavailable and normalizes the tool response after execution.
    participant Scanner
    participant Adapter
    participant Tool as External tool
    Scanner->>Adapter: Validated source and timeout
    Adapter->>Adapter: Check availability
    alt Tool unavailable
        Adapter-->>Scanner: Typed dependency failure
    else Tool available
        Adapter->>Tool: Run with limits
        Tool-->>Adapter: Output and process status
        Adapter-->>Scanner: Observations or typed failure
    end
```

```python
class ToolAdapter(Protocol):
    tool_id: str
    version: str
    capabilities: frozenset[Capability]

    def available(self) -> bool:
        """Return whether the tool is usable."""

    def run(self, source: ScanSource, *, timeout_seconds: int) -> CollectionResult:
        """Run the tool and normalize output or a typed failure."""
```

### Adapter guarantees

| Guarantee | Implementation |
| --- | --- |
| Presence-checked | `shutil.which()` before invocation |
| Bounded output | Per-adapter byte limit on stdout/stderr |
| Timeout enforcement | Per-invocation subprocess timeout |
| No shell invocation | Argument vector only, never `shell=True` |
| Failure typing | Every exit path produces a typed `CollectionFailure` |
| Redacted logging | Sensitive arguments (e.g., `--pskcrack=`) redacted |

### Why adapters matter

1. **Graceful degradation**: Missing tools reduce coverage but don't fail
   the scan.

2. **Licensing isolation**: GPL tools (nmap, ike-scan) are optional
   dependencies, not embedded.

3. **Testability**: Adapters can be mocked for unit testing without network
   or subprocess fixtures.

4. **Future extensibility**: Adding a new tool requires one adapter file, not
   changes throughout the codebase.

## 4. Knowledge base design

The knowledge base maps algorithm identifiers to cryptographic facts.

### Current structure

```
algorithm_name → {
    primitive: "kem" | "key-agree" | "enc" | "signature" | ...,
    oid: "2.16.840.1.101.3.4.2.1" | null,
    nist_quantum_security_level: 0 | 1 | 3 | 5 | null,
    classical_security_bits: 128 | 192 | 256 | null,
    deprecated: bool,
}
```

### Structural classification

PQC classification uses structural matching, not allowlists:

```python
def is_hybrid_pq(name: str) -> bool:
    """PQ KEM + classical half (X25519MLKEM768, SecP256r1MLKEM768, ...)."""
    return is_pq_kem(name) and has_classical_half(name)
```

This ensures that future ML-KEM parameter sets (ML-KEM-1024, etc.) are
automatically classified without code changes.

### Registry backing

Canonical algorithm names are backed by the CycloneDX 1.7 crypto registry,
ensuring CBOM output uses standard identifiers.

## 5. Policy evaluation

Policy turns observations into findings with severity and readiness.

### Current model

```python
@dataclass
class PolicyRule:
    id: str                    # "tls.hybrid.negotiated_pq"
    finding_type: str          # "tls.kex.hybrid"
    title: str
    description: str
    severity: Severity         # INFO, LOW, MEDIUM, HIGH, CRITICAL
    readiness: Readiness       # QUANTUM_SAFE, TRANSITIONAL_HYBRID, ...
    confidence: Confidence     # LOW, MEDIUM, HIGH
    conditions: tuple[RuleCondition, ...]
```

### Readiness levels

| Level | Meaning |
| --- | --- |
| `QUANTUM_SAFE` | Pure PQC with no classical fallback |
| `TRANSITIONAL_HYBRID` | PQC + classical (e.g., X25519MLKEM768) |
| `QUANTUM_VULNERABLE` | Classical only; harvest-now-decrypt-later risk |
| `UNKNOWN` | Could not determine |
| `NOT_APPLICABLE` | N/A for this context |

### Finding severity

| Severity | Meaning |
| --- | --- |
| `CRITICAL` | Immediate exploitation risk (NULL cipher, known CVE) |
| `HIGH` | Significant weakness (weak key exchange) |
| `MEDIUM` | Hardening opportunity (classical-only) |
| `LOW` | Informational (weak cipher accepted but not preferred) |
| `INFO` | Positive observation (PQC hybrid enabled) |

## 6. Output contract

The collector produces a versioned, deterministic CBOM.

### Guarantees

| Guarantee | Implementation |
| --- | --- |
| CycloneDX 1.7 compliant | Pinned schema validation in tests |
| Deterministic | Same input → same CBOM (canonicalized IDs) |
| Complete or partial | Never empty on failure; typed failures preserved |
| stdout = result | Machine output on stdout, diagnostics on stderr |
| Exit codes | 0 = complete, 2 = target failure, 3 = local dep, 4 = usage |

### Output modes

| Mode | Flag | Content |
| --- | --- | --- |
| Rich | (default) | Terminal-formatted tables and colors |
| JSON | `--json` | Single JSON document |
| JSONL | `--jsonl` | Newline-delimited JSON records |
| CBOM | `--cbom` | CycloneDX 1.7 JSON |
| Bundle | `--output-dir` | All formats to directory |

## 7. Enterprise integration

The collector is designed to be embedded in enterprise platforms without
modification.

### Integration points

| Integration | Contract |
| --- | --- |
| CLI subprocess | Exit code + stdout artifact + optional `--output-dir` |
| QuKit MCP | Tool invocation → artifact store → resource read |
| CRYSP | `QureddyResource.java` process wrapper |
| EnXemble | Container subprocess with bundle output |

### What the collector does NOT do

- **Persistence**: The platform stores CBOMs; the collector is stateless.
- **Authentication**: The platform handles tenant auth; collector scans are
  unauthenticated probes.
- **Rate limiting**: The platform enforces per-tenant limits; collector
  executes single scans.
- **Routing**: The platform selects regional collectors; collector runs
  locally.

## 8. Comparison to alternatives

### vs. SandboxAQ AQtive Guard

| Aspect | QuReddy | AQtive Guard |
| --- | --- | --- |
| Deployment | Agentless CLI/container | Agent-based sensors |
| Modalities | Live endpoint probing | Network + App + Filesystem |
| Multi-tool | Planned (COL-012) | Built-in |
| PQC classification | Structural | Full NIST PQC |
| License | PolyForm NC | Commercial |

### vs. IBM CBOMkit

| Aspect | QuReddy | CBOMkit |
| --- | --- | --- |
| Primary mode | Live endpoint | Source code / container |
| Multi-tool fusion | Planned | No |
| CycloneDX version | 1.7 (pinned) | 1.6 |
| License | PolyForm NC | Apache 2.0 |

### vs. testssl.sh

| Aspect | QuReddy | testssl.sh |
| --- | --- | --- |
| Output | CycloneDX CBOM | Text / JSON |
| PQC focus | Primary | Minimal |
| Protocols | TLS + SSH + IKE | TLS only |
| Vulnerability checks | Via adapter (planned) | Deep coverage |
| License | PolyForm NC | GPL v2 |

## Related documentation

- [Architecture](architecture.md) — Module map and scan flows
- [Multi-tool fusion](multi-tool-fusion.md) — Planned multi-tool architecture
- [Milestones](../reference/milestones.md) — Shipped and planned capabilities
- [Known limitations](../reference/known-limitations.md) — Current constraints
