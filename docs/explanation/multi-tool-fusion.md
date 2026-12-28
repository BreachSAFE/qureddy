# Multi-tool fusion

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Explanation](README.md)

[![Diátaxis explanation](https://img.shields.io/badge/Di%C3%A1taxis-explanation-8250df?style=flat-square)](https://diataxis.fr/explanation/)

This page explains the design rationale for multi-tool fusion in the QuReddy
collector. It covers why a single tool is insufficient for complete TLS
enumeration, how multiple tools complement each other, and how their
observations are reconciled.

## Contents

1. [The problem and current solution](#1-the-problem-and-current-solution)
2. [Tool coverage comparison](#2-tool-coverage-comparison)
3. [Fusion architecture](#3-fusion-architecture)
4. [Reconciliation](#4-reconciliation)
5. [Confidence scoring](#5-confidence-scoring)
6. [Implementation status](#6-implementation-status)

## 1. The problem (and current solution)

### OpenSSL 3.x refuses weak ciphers

OpenSSL 3.x enforces modern security defaults by refusing to negotiate
deprecated cipher suites:

| Cipher family | OpenSSL 3.x behavior |
| --- | --- |
| RC4 (all variants) | Connection refused |
| 3DES / DES | Connection refused |
| NULL ciphers | Connection refused |
| EXPORT ciphers | Connection refused |
| Anonymous key exchange (ADH) | Connection refused |
| MD5-based cipher suites | Connection refused |

This is a security improvement for production use, but it creates a blind spot
for cryptographic inventory tools that only use OpenSSL 3.x.

### Current solution: bundled OpenSSL 1.0.2u

QuReddy ships bundled OpenSSL 1.0.2u binaries for macOS (arm64 and x86_64) in
`_vendor/openssl-legacy/1.0.2u/`. The `legacy_probe.py` module automatically:

1. Discovers the bundled binary via `_packaged_legacy_candidates()`
2. Runs parallel sweeps with modern OpenSSL 3.5 and legacy 1.0.2u
3. Merges findings from both runtimes

The legacy binary is built with `enable-weak-ssl-ciphers enable-ssl2 enable-ssl3
enable-ssl3-method` specifically for evidence collection.

### Why multi-tool fusion is still valuable

The bundled 1.0.2u closes the primary weak-cipher gap. Multi-tool fusion with
nmap and testssl.sh would add:

| Capability | OpenSSL 1.0.2u | nmap | testssl.sh |
| --- | --- | --- | --- |
| Weak cipher enumeration | ✓ | ✓ | ✓ |
| Vulnerability checks (Heartbleed, ROBOT) | ✗ | ✗ | ✓ |
| Cross-validation / confidence boost | — | ✓ | ✓ |
| Linux/Windows without bundled binary | ✗ | ✓ | ✓ |

Multi-tool fusion is a P2 enhancement for defense-in-depth, not a P1 coverage
gap.

## 2. Tool coverage comparison

Different tools have different strengths:

| Capability | OpenSSL 3.5 | OpenSSL 1.0.2u | nmap | testssl.sh |
| --- | --- | --- | --- | --- |
| TLS 1.3 groups | ✓ | ✗ | ✓ | ✓ |
| ML-KEM hybrid | ✓ | ✗ | ✗ | ✗ |
| Legacy ciphers (RC4, 3DES) | ✗ | ✓ | ✓ | ✓ |
| NULL/EXPORT ciphers | ✗ | ✓ | ✓ | ✓ |
| Vulnerability checks | ✗ | ✗ | ✗ | ✓ |
| Certificate chain | ✓ | ✓ | ✓ | ✓ |
| Bundled in QuReddy | ✓ Required | ✓ macOS | ✗ Optional | ✗ Optional |

### Why each tool matters

**OpenSSL 3.5** (required): The only tool that can probe ML-KEM hybrid key
exchange (X25519MLKEM768, SecP256r1MLKEM768). Essential for PQC readiness
assessment. QuReddy requires OpenSSL 3.5+ with hybrid group support.

**OpenSSL 1.0.2u** (bundled): Can negotiate legacy ciphers that OpenSSL 3.x
refuses. Bundled for macOS; built at container image time for Docker; manual
install for Linux/Windows native. The `legacy_probe.py` module runs both
runtimes in parallel and merges findings.

**nmap ssl-enum-ciphers** (optional, planned): Enumerates all supported cipher
suites through brute-force probing. Would provide redundant coverage for
platforms without bundled 1.0.2u. License: GPL-2.0.

**testssl.sh** (optional, planned): Deep vulnerability testing (Heartbleed,
ROBOT, POODLE, etc.) in addition to cipher enumeration. The primary value-add
over bundled 1.0.2u. License: GPL-2.0.

## 3. Fusion architecture

Multi-tool fusion follows the existing adapter pattern:

```
┌─────────────────────────────────────────────────────────────────┐
│                        Adapter Layer                             │
│                                                                  │
│   ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐       │
│   │ OpenSSL  │  │ OpenSSL  │  │  nmap    │  │ testssl  │       │
│   │  3.5     │  │  1.1     │  │ ssl-enum │  │   .sh    │       │
│   ├──────────┤  ├──────────┤  ├──────────┤  ├──────────┤       │
│   │ TLS 1.3  │  │ Legacy   │  │ Full     │  │ Full +   │       │
│   │ Hybrid   │  │ ciphers  │  │ cipher   │  │ vulns    │       │
│   │ Control  │  │          │  │ enum     │  │          │       │
│   └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘       │
│        │             │             │             │              │
│        │      OPTIONAL + PRESENCE-CHECKED        │              │
│        │             │             │             │              │
└────────┼─────────────┼─────────────┼─────────────┼──────────────┘
         │             │             │             │
         └─────────────┴─────────────┴─────────────┘
                              │
                    ┌─────────▼─────────┐
                    │    Reconcile      │
                    │    (union +       │
                    │     provenance)   │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │   Knowledge Base  │
                    │   (classify)      │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │      Policy       │
                    │   (evaluate)      │
                    └─────────┬─────────┘
                              │
                    ┌─────────▼─────────┐
                    │      Assemble     │
                    │   (CycloneDX)     │
                    └───────────────────┘
```

### Adapter guarantees

Each adapter enforces the same contract:

| Guarantee | Implementation |
| --- | --- |
| Optional | Missing tool degrades coverage, doesn't fail scan |
| Presence-checked | `shutil.which()` before invocation |
| Bounded output | Per-adapter byte limit on subprocess output |
| Timeout | Per-invocation timeout with process kill |
| No shell | Argument vector only |
| Failure typed | Every exit path produces `CollectionFailure` |

## 4. Reconciliation

```mermaid
flowchart TD
    accTitle: Proposed reconciliation of tool observations
    accDescr: The planned reconciler groups observations by canonical algorithm name and retains their sources. Agreement informs confidence and conflicting observations require review.
    first["Tool A observation"] --> group["Proposed reconciler"]:::focus
    second["Tool B observation"] --> group
    group --> names["Group by canonical algorithm"]
    names --> source["Retain sources and evidence IDs"]
    source --> compare{"Do the tools agree?"}
    compare -->|Yes| consistent["Higher confidence"]:::result
    compare -->|No| conflict["Flag both results for review"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

The reconciliation module unions observations from multiple tools while
preserving provenance.

### Input

Each adapter produces a list of observations:

```python
# From OpenSSL 3.5
[
    Observation(algorithm="X25519MLKEM768", source="openssl/3.5.7"),
    Observation(algorithm="X25519", source="openssl/3.5.7"),
    Observation(algorithm="TLS_AES_256_GCM_SHA384", source="openssl/3.5.7"),
]

# From nmap
[
    Observation(algorithm="TLS_RSA_WITH_RC4_128_SHA", source="nmap/7.95"),
    Observation(algorithm="TLS_RSA_WITH_AES_256_GCM_SHA384", source="nmap/7.95"),
    Observation(algorithm="TLS_AES_256_GCM_SHA384", source="nmap/7.95"),
]
```

### Union with normalization

The reconciler:

1. Normalizes algorithm names to canonical form
2. Groups observations by canonical name
3. Records which tools observed each algorithm
4. Assigns confidence based on agreement

```python
@dataclass
class ReconciledObservation:
    canonical_name: str           # "TLS_AES_256_GCM_SHA384"
    observed_by: frozenset[str]   # {"openssl/3.5.7", "nmap/7.95"}
    confidence: Confidence        # HIGH (N > 1)
    raw_names: frozenset[str]     # original tool-specific names
    evidence_ids: tuple[str, ...] # links to raw Evidence records
```

### Output

The reconciled observations include:

| Algorithm | Observed by | Confidence |
| --- | --- | --- |
| X25519MLKEM768 | {openssl/3.5.7} | MEDIUM |
| X25519 | {openssl/3.5.7} | MEDIUM |
| TLS_AES_256_GCM_SHA384 | {openssl/3.5.7, nmap/7.95} | HIGH |
| TLS_RSA_WITH_RC4_128_SHA | {nmap/7.95} | MEDIUM |
| TLS_RSA_WITH_AES_256_GCM_SHA384 | {nmap/7.95} | MEDIUM |

Note: RC4 is only seen by nmap because OpenSSL 3.x refuses to negotiate it.
This is expected and correct.

## 5. Confidence scoring

Confidence reflects how certain we are about an observation.

### Scoring rules

| Condition | Confidence | Rationale |
| --- | --- | --- |
| Observed by N > 1 tools | HIGH | Multiple independent sources agree |
| Observed by 1 tool, expected | MEDIUM | Tool is authoritative for this check |
| Observed by 1 tool, unexpected | LOW | Possible false positive |
| Contradictory observations | Flagged | Requires human review |

### Expected single-tool observations

Some observations are inherently single-tool:

| Observation | Expected tool | Rationale |
| --- | --- | --- |
| ML-KEM hybrid | OpenSSL 3.5 only | Only tool with ML-KEM support |
| RC4 / 3DES / NULL | nmap or testssl | OpenSSL 3.x refuses to negotiate |
| ROBOT vulnerability | testssl only | Specialized vuln check |

These get MEDIUM confidence despite single-tool observation because the tool
is authoritative for that check.

### Contradictions

Contradictions should be rare but can occur:

| Scenario | Resolution |
| --- | --- |
| Tool A says cipher supported, Tool B says not | Report both; flag for review |
| Different protocol versions reported | Report union; note inconsistency |
| Timeout vs. connection refused | Report most informative failure |

## 6. Implementation status

| Component | Status | Tracking |
| --- | --- | --- |
| IKE adapter (ike-scan) | ✓ Shipped | — |
| nmap adapter | Planned | COL-012 |
| testssl adapter | Planned | COL-013 |
| tlsx adapter | Planned | COL-014 |
| Reconciliation module | Planned | COL-015 |

### Effort estimate

| Phase | Work | Effort |
| --- | --- | --- |
| nmap adapter | Follow IKE pattern | 3-4 days |
| testssl adapter | Follow IKE pattern | 3-4 days |
| Reconciliation module | Union + confidence | 3-4 days |
| Integration + tests | End-to-end | 3-4 days |

Total: ~2 weeks to close the coverage gap.

## Related documentation

- [Known limitations § OpenSSL 3.x cipher coverage](../reference/known-limitations.md#1-openssl-3x-cipher-coverage)
- [Milestones § Multi-tool enhancements](../reference/milestones.md#41-multi-tool-enhancements-p2)
- [Collector architecture](collector-architecture.md)
- [Architecture](architecture.md)
