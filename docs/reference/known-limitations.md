# Known limitations

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

This page documents known limitations, coverage gaps, and constraints of the
QuReddy collector. Each limitation includes severity, affected scope, and
planned resolution.

## Contents

1. [OpenSSL 3.x cipher coverage](#1-openssl-3x-cipher-coverage)
2. [Knowledge base structure](#2-knowledge-base-structure)
3. [Policy engine](#3-policy-engine)
4. [Protocol coverage](#4-protocol-coverage)
5. [Operational constraints](#5-operational-constraints)
6. [Severity definitions](#6-severity-definitions)

## 1. OpenSSL 3.x cipher coverage

| Attribute | Value |
| --- | --- |
| Severity | P2 (Medium) |
| Tags | `coverage-gap`, `weak-cipher` |
| Affected | TLS scan on non-macOS platforms without legacy OpenSSL |
| Tracking | — |

### Description

OpenSSL 3.x refuses to negotiate weak and deprecated cipher suites including:

- RC4 (all variants)
- 3DES / DES
- NULL ciphers
- EXPORT ciphers
- Anonymous key exchange (ADH, AECDH)
- MD5-based cipher suites

This is by design in OpenSSL 3.x to enforce modern security defaults.

### Current coverage

QuReddy ships bundled OpenSSL 1.0.2u binaries for macOS (arm64 and x86_64) in
`_vendor/openssl-legacy/1.0.2u/`. The `legacy_probe.py` module automatically:

1. Discovers the bundled binary via `_packaged_legacy_candidates()`
2. Falls back to managed paths (`~/.cache/qureddy/openssl-legacy/`)
3. Falls back to native paths (`/opt/openssl-legacy/`, Homebrew `openssl@1.0`)
4. Runs parallel sweeps with modern OpenSSL 3.5 and legacy 1.0.2u
5. Merges findings from both runtimes

The legacy probe uses iterative exclusion (same method as testssl.sh) to
enumerate all accepted ciphers in O(accepted_count) handshakes per protocol.

### Remaining gaps

```mermaid
flowchart TD
    accTitle: Interpreting missing legacy cipher results
    accDescr: Inspect legacy sweep coverage before drawing conclusions. A missing runtime or an incomplete sweep leaves gaps. A complete sweep describes only the tested candidates.
    Absent["No weak cipher reported"]:::focus --> Runtime{"Legacy probe ran?"}
    Runtime -->|No| Local["Check runtime availability"]
    Runtime -->|Yes| Sweep{"Sweep complete?"}
    Sweep -->|No| Gaps["Review skipped or failed probes"]
    Sweep -->|Yes| Measured["Limit conclusions to tested suites"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

| Platform | Legacy coverage | Notes |
| --- | --- | --- |
| macOS | ✅ Bundled | arm64 + x86_64 binaries shipped |
| Linux container | ✅ Built | Dockerfile builds 1.0.2u at image time |
| Linux native | ⚠ Manual | User must install and set `QUREDDY_LEGACY_OPENSSL` |
| Windows | ⚠ Manual | User must install and set `QUREDDY_LEGACY_OPENSSL` |

### Workaround (Linux/Windows native)

Set the environment variable or CLI flag:

```bash
export QUREDDY_LEGACY_OPENSSL=/path/to/openssl-1.0.2u/bin/openssl
qureddy scan example.com
```

Or pass explicitly:

```bash
qureddy scan --legacy-openssl /path/to/openssl example.com
```

### Planned enhancements

COL-012 (nmap adapter) and COL-013 (testssl adapter) would provide redundant
weak-cipher coverage plus vulnerability checks (Heartbleed, ROBOT, POODLE).
These are P2 enhancements, not P1 coverage gaps, since the bundled 1.0.2u
already closes the primary weak-cipher detection gap on supported platforms.

## 2. Knowledge base structure

| Attribute | Value |
| --- | --- |
| Severity | P2 (Medium) |
| Tags | `maintainability`, `architecture` |
| Affected | Algorithm classification accuracy, maintenance burden |
| Tracking | COL-016, COL-017 |

### Description

The knowledge base (algorithm name → primitive → OID → NIST quantum security
level → classical security bits) is currently scattered across multiple modules:

- `core/pqc.py` — PQ KEM classification
- `core/algorithm_profile.py` — Full algorithm profiles
- `core/crypto_catalog/` — CycloneDX registry integration
- `core/crypto_strength.py` — Classical strength tables
- `core/signatures.py` — PQC signature classification
- `core/ssh_algorithms.py` — SSH-specific tables
- `core/tls_cipher_suites.py` — TLS cipher mappings

### Impact

- No single source of truth for algorithm metadata
- Some strength tables are duplicated
- OID mappings are incomplete for some primitives
- Adding a new algorithm requires changes in multiple files

### Workaround

None. The current structure works correctly but increases maintenance burden.

### Planned fix

COL-016 and COL-017 will consolidate the knowledge base into a single `kb/`
module with JSON-based registry that can be updated without code changes.

## 3. Policy engine

| Attribute | Value |
| --- | --- |
| Severity | P3 (Low) |
| Tags | `extensibility`, `enterprise` |
| Affected | Custom policy rules |
| Tracking | COL-018 |

### Description

Policy rules are Python-hardcoded in `core/policy.py` as a tuple of
`PolicyRule` dataclasses. The current implementation has approximately 15 rules
covering TLS hybrid/classical classification.

### Impact

- Adding or modifying a rule requires a code change
- Rules cannot be customized per-deployment without forking
- No hot-reload capability

### Workaround

None for end users. Contributors can modify `MVP_POLICY` in `core/policy.py`.

### Planned fix

COL-018 will optionally migrate policy evaluation to Rego/OPA, keeping Python
as a fallback for environments without OPA. This makes rules data instead of
code.

## 4. Protocol coverage

### 4.1 TLS coverage

| Feature | Status | Notes |
| --- | --- | --- |
| TLS 1.3 key exchange | ✓ Shipped | Hybrid PQ and classical groups |
| TLS 1.2 cipher suites | ✓ Shipped | Via legacy probe |
| TLS 1.1 / 1.0 | ✓ Shipped | Via legacy probe |
| Certificate signatures | ✓ Shipped | Leaf certificate |
| Certificate chain | ✓ Shipped | Presented chain, no validation |
| STARTTLS (SMTP, IMAP, etc.) | ✓ Shipped | `--starttls` flag |
| Client certificate auth | ✗ Not supported | Scan is unauthenticated |
| Weak cipher enumeration | ⚠ Partial | See §1 |

### 4.2 SSH coverage

| Feature | Status | Notes |
| --- | --- | --- |
| Key exchange algorithms | ✓ Shipped | KEXINIT observation |
| Host key algorithms | ✓ Shipped | KEXINIT observation |
| Encryption algorithms | ✓ Shipped | KEXINIT observation |
| MAC algorithms | ✓ Shipped | KEXINIT observation |
| Compression algorithms | ✓ Shipped | KEXINIT observation |
| Authenticated session | ✗ Not supported | Scan closes before auth |

### 4.3 IKE coverage

| Feature | Status | Notes |
| --- | --- | --- |
| IKEv1 Main Mode | ✓ Shipped | Via ike-scan adapter |
| IKEv1 Aggressive Mode | ✓ Shipped | Via ike-scan adapter |
| IKEv2 | ✓ Shipped | Via ike-scan adapter |
| Transform enumeration | ✓ Shipped | SA payload parsing |
| PSK hash exposure | ✓ Shipped | Aggressive mode detection |
| IKE_AUTH | ✗ Not supported | No authenticated negotiation |

### 4.4 Planned modalities

| Modality | Status | Tracking |
| --- | --- | --- |
| Local crypto config | Planned | COL-019 |
| Source code | Planned | COL-020 |
| eBPF passive observer | Planned | COL-021 |
| Wallet/blockchain | Planned | COL-022 |

## 5. Operational constraints

### 5.1 Resource bounds

| Constraint | Default | Configurable |
| --- | --- | --- |
| Scan timeout | 30 seconds | `--timeout` |
| Subprocess output limit | 256 KB | Per adapter |
| Retry count | 0 | `--retries` |
| Concurrent probes | Sequential | Not configurable |

### 5.2 Output bounds

| Constraint | Limit | Notes |
| --- | --- | --- |
| CBOM size | No hard limit | Typically < 100 KB |
| JSON output | No hard limit | Typically < 50 KB |
| Finding count | No hard limit | Typically < 50 |

### 5.3 External dependencies

| Dependency | Required | Optional | Notes |
| --- | --- | --- | --- |
| OpenSSL 3.5+ | Yes | — | TLS probes |
| OpenSSL 1.1.x | — | Yes | Legacy cipher probe |
| ike-scan | — | Yes | IKE probes |
| nmap | — | Planned | Weak cipher detection |
| testssl.sh | — | Planned | Vulnerability detection |

### 5.4 Network requirements

- Outbound TCP to target port (default 443 for TLS, 22 for SSH, 500 for IKE)
- Outbound UDP for IKE (port 500, optionally 4500 for NAT-T)
- No inbound connections required
- DNS resolution for hostname targets

## 6. Severity definitions

| Severity | Priority | Description |
| --- | --- | --- |
| Critical | P0 | Blocks release, compliance, or security. Requires immediate fix. |
| High | P1 | Significant impact on coverage or accuracy. Planned for next milestone. |
| Medium | P2 | Affects maintainability or usability. Scheduled for future work. |
| Low | P3 | Minor impact. Nice-to-have improvement. |

## Related documentation

- [Milestones](milestones.md)
- [Failure categories](failure-categories.md)
- [Architecture](../explanation/architecture.md)
- [CLI reference](cli.md)
