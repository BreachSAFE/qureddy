# Project milestone reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

This page records shipped, verified, and planned scope. It does not treat a
planned milestone, open issue, or accepted design as a delivered artifact.

## Contents

1. [Status definitions](#1-status-definitions)
2. [Priority definitions](#2-priority-definitions)
3. [Shipped milestones](#3-shipped-milestones)
4. [Planned milestones](#4-planned-milestones)
5. [Current release program](#5-current-release-program)
6. [Non-goals](#6-non-goals)
7. [Tags](#7-tags)
8. [Related documentation](#8-related-documentation)

## 1. Status definitions

| Status | Meaning |
| --- | --- |
| Shipped | Present in the package version and public source |
| Verified | Shipped behavior has named local, hosted, schema, or live proof |
| Release candidate | Code and metadata are staged for publication; registry rehearsal is incomplete |
| Planned | Tracked intent without a shipped implementation |

```mermaid
flowchart TD
    accTitle: What supports each milestone status
    accDescr: A tracked plan and a staged release candidate precede shipment. Shipped scope appears in the package and public source. Verification adds named evidence for that behavior.
    Scope["Milestone evidence"]:::focus -->|Tracked intent| Plan["Planned"]
    Scope -->|Staged for publication| Candidate["Release candidate"]
    Scope -->|In package and source| Delivered["Shipped"]
    Delivered -->|Named proof| Verified["Verified"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## 2. Priority definitions

| Priority | Meaning | Examples |
| --- | --- | --- |
| P0 | Critical path. Blocks release, revenue, compliance, or security. | CycloneDX compliance, typed failures |
| P1 | High value. Significant customer value or competitive differentiation. | Multi-tool fusion, SSH scanner |
| P2 | Important. Improves coverage, usability, or maintainability. | KB consolidation, local config scanner |
| P3 | Nice-to-have. Future consideration, R&D, or exploration. | Rego policy, wallet scanner |

## 3. Shipped milestones

| ID | Priority | Status | Scope | Evidence |
| --- | --- | --- | --- | --- |
| COL-001 | P0 | Shipped | TLS 1.3 hybrid and classical control probes | Public `v0.1.0` tag, 2026-05-10 |
| COL-002 | P0 | Verified | CycloneDX 1.7 CBOM output with pinned schema | PRs #48, #51, 2026-07-27 |
| COL-003 | P0 | Shipped | Typed failure categories and exit codes | Current source and tests |
| COL-004 | P0 | Shipped | Partial-failure preservation | Current source and tests |
| COL-005 | P1 | Shipped | SSH and SFTP key exchange observation | PR #22, 2026-07-23 |
| COL-006 | P1 | Shipped | IKE/IPsec bounded adapter (ike-scan) | Current source and tests |
| COL-007 | P1 | Shipped | Legacy TLS 1.0, 1.1, and 1.2 enumeration | Current source and tests |
| COL-008 | P1 | Shipped | Leaf certificate signature observation | Current source and tests |
| COL-009 | P1 | Shipped | Structural PQC classification (not allowlist) | Current source and tests |
| COL-010 | P2 | Shipped | Provenance tracking (runtime field) | Current source and tests |
| COL-011 | P2 | Shipped | Deterministic finding identity | Current source and tests |
| COL-023 | P1 | Shipped | Bundled OpenSSL 1.0.2u for weak cipher detection | `_vendor/openssl-legacy/1.0.2u/` |
| COL-024 | P1 | Shipped | Legacy probe with parallel sweep + merge | `legacy_probe.py`, resolver.py |
| PKG-001 | P1 | Shipped | Installable wheel and source distribution | TestPyPI `v0.9.37` |
| PKG-002 | P1 | Shipped | Container distribution | [Docker Hub tags](https://hub.docker.com/r/breachsafe/qureddy/tags) |

## 4. Planned milestones

### 4.1 Multi-tool enhancements (P2)

| ID | Priority | Status | Scope | Tags |
| --- | --- | --- | --- | --- |
| COL-012 | P2 | Planned | Multi-tool TLS adapter: nmap ssl-enum-ciphers | `weak-cipher`, `redundancy` |
| COL-013 | P2 | Planned | Multi-tool TLS adapter: testssl.sh | `vulnerability`, `enhancement` |
| COL-015 | P2 | Planned | Reconciliation module (multi-tool union) | `accuracy`, `multi-tool` |

QuReddy bundles OpenSSL 1.0.2u for macOS (ARM64 and x86_64). The
[Dockerfile](../../Dockerfile) copies both Linux OpenSSL versions from
a separate runtime image pinned by digest. The
`legacy_probe.py` module runs parallel sweeps with modern OpenSSL 3.5 and
legacy 1.0.2u, merging findings from both runtimes. This closes the primary
weak-cipher detection gap on supported platforms.

**Value of multi-tool fusion**: Adding nmap and testssl.sh adapters would
provide:

- Redundant weak-cipher coverage for Linux/Windows native installs
- Vulnerability checks (Heartbleed, ROBOT, POODLE) via testssl.sh
- Cross-validation and confidence scoring from multiple independent sources

See [Known limitations § OpenSSL 3.x cipher coverage](known-limitations.md#1-openssl-3x-cipher-coverage).

### 4.2 Architecture improvements (P2)

| ID | Priority | Status | Scope | Tags |
| --- | --- | --- | --- | --- |
| COL-014 | P2 | Planned | Multi-tool TLS adapter: tlsx (MIT license) | `licensing`, `portability` |
| COL-016 | P2 | Planned | Knowledge base consolidation | `maintainability`, `accuracy` |
| COL-017 | P2 | Planned | Normalize module extraction | `maintainability`, `architecture` |

**Problem statement**: The knowledge base (algorithm → primitive → NIST level)
is scattered across `core/pqc.py`, `core/algorithm_profile.py`, and
`core/crypto_*.py`. Canonicalization logic is embedded in classifiers.

**Solution**: Extract to consolidated `kb/` and `normalize/` modules with a
single entry point and JSON-based registry for updates without code changes.

### 4.3 Extensibility (P3)

| ID | Priority | Status | Scope | Tags |
| --- | --- | --- | --- | --- |
| COL-018 | P3 | Planned | Policy migration to Rego | `extensibility`, `enterprise` |

**Problem statement**: Policy rules are Python-hardcoded in `core/policy.py`.
Adding or modifying a rule requires a code change and release.

**Solution**: Migrate to Rego/OPA with Python fallback for environments without
OPA. Rules become data, not code.

### 4.4 Future modalities

| ID | Priority | Status | Scope | Tags |
| --- | --- | --- | --- | --- |
| COL-019 | P2 | Planned | Local cryptographic configuration scanner | `static`, `local` |
| COL-020 | P2 | Planned | Source-code scanner (supplement CBOMkit) | `source`, `static` |
| COL-021 | P2 | Planned | eBPF passive TLS observer | `passive`, `runtime`, `kernel` |
| COL-022 | P3 | Planned | Wallet/blockchain address scanner | `blockchain`, `niche` |

## 5. Current release program

The initial release sequence (issues #30 through #36) is complete.
Check the [Docker Hub tags](https://hub.docker.com/r/breachsafe/qureddy/tags)
for the version and architectures available for each image. The source,
Python package and container can have different release dates.

The [email security masterclass](../how-to/scan/masterclass/email-security.md)
uses the signed message and delivery record from the
[packaged examples](../../tests/artifacts/README.md).
It compares message, policy and delivery scores and follows a CBOM into CRYPT.

Track active work on GitHub.

- [Milestones list](https://github.com/breachsafe/qureddy/milestones)
- [Issue tracker](https://github.com/breachsafe/qureddy/issues)

This page records milestone definitions; the tracker is the source of truth for
current state and ownership.

## 6. Non-goals

QuReddy does not provide:

- binary or firmware scanning;
- automated remediation;
- an always-on endpoint agent;
- AI or non-human identity inventory;
- hidden telemetry;
- support for end-of-life platforms;
- a hosted multi-tenant service in this repository;
- persistence, dashboards, or user management (see CRYSP/EnXemble).

## 7. Tags

Tags categorize milestones for filtering and search.

### Capability tags

| Tag | Meaning |
| --- | --- |
| `collector` | Relates to data collection |
| `protocol` | Relates to protocol support (TLS, SSH, IKE) |
| `output` | Relates to output formats (JSON, CBOM, Rich) |

### Quality tags

| Tag | Meaning |
| --- | --- |
| `coverage-gap` | Addresses a detection coverage gap |
| `weak-cipher` | Relates to weak/legacy cipher detection |
| `vulnerability` | Relates to known vulnerability detection |
| `accuracy` | Improves detection accuracy |
| `multi-tool` | Involves multiple tool adapters |

### Architecture tags

| Tag | Meaning |
| --- | --- |
| `maintainability` | Improves code maintainability |
| `architecture` | Structural/architectural change |
| `licensing` | Relates to licensing considerations |
| `portability` | Improves cross-platform portability |
| `extensibility` | Improves extensibility |

### Modality tags

| Tag | Meaning |
| --- | --- |
| `static` | Static/offline analysis |
| `passive` | Passive observation (no probe traffic) |
| `runtime` | Runtime observation |
| `kernel` | Kernel-level observation |
| `source` | Source code analysis |
| `local` | Local filesystem analysis |

## 8. Related documentation

- [Changelog](../../CHANGELOG.md)
- [Known limitations](known-limitations.md)
- [Architecture](../explanation/architecture.md)
- [Local release gate](../contributors/local-release-gate.md)
- [CBOM conformance](../contributors/cbom-conformance.md)
