# FIPS 203: ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Sources](README.md)

Source: <https://brandefense.io/pqc/standards/fips-203-ml-kem/>
Retrieved: 2026-12-12

## Contents

1. [Overview](#1-overview)
2. [Parameter sets](#2-parameter-sets)
3. [Technical foundation](#3-technical-foundation)
4. [Operational characteristics](#4-operational-characteristics)
5. [Interoperability](#5-interoperability)
6. [Deprecation timeline](#6-deprecation-timeline)

## 1. Overview

ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism) is NIST's post-quantum
standard published as FIPS 203 on August 13, 2024. It enables two parties to
establish a 32-byte shared secret resistant to quantum computer attacks, replacing
RSA key transport and Diffie-Hellman key agreement.

## 2. Parameter sets

| Parameter Set | Security Category | Classical Strength | Encapsulation Key | Decapsulation Key | Ciphertext | Shared Secret |
|---------------|-------------------|-------------------|-------------------|-------------------|------------|---------------|
| ML-KEM-512 | 1 | 128 bits | 800 bytes | 1,632 bytes | 768 bytes | 32 bytes |
| ML-KEM-768 | 3 | 192 bits | 1,184 bytes | 2,400 bytes | 1,088 bytes | 32 bytes |
| ML-KEM-1024 | 5 | 256 bits | 1,568 bytes | 3,168 bytes | 1,568 bytes | 32 bytes |

```mermaid
flowchart TD
    accTitle: ML-KEM ciphertext and shared secret sizes
    accDescr: The ciphertext grows from 768 to 1,088 to 1,568 bytes across the three parameter sets. Each produces a 32-byte shared secret.
    Operation["ML-KEM encapsulation"]:::focus -->|All sets| Secret["32-byte shared secret"]:::result
    Operation --> Ciphertext["Ciphertext by parameter set"]
    Ciphertext -->|ML-KEM-512| Small["768 bytes"]
    Ciphertext -->|ML-KEM-768| Medium["1,088 bytes"]
    Ciphertext -->|ML-KEM-1024| Large["1,568 bytes"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

**NIST Recommendation:** ML-KEM-768 provides a large security margin at reasonable
performance cost and serves as the default.

## 3. Technical foundation

ML-KEM relies on the Module Learning With Errors (MLWE) problem over a polynomial
ring with:

| Parameter | Value |
|-----------|-------|
| n | 256 |
| q (modulus) | 3,329 |

This lattice-based approach resists both classical and quantum algorithms,
contrasting with RSA and elliptic curve cryptography vulnerable to Shor's algorithm.

## 4. Operational characteristics

| Characteristic | Description |
|----------------|-------------|
| Shared secret size | Always 32 bytes, usable directly as a symmetric key |
| Asymmetric design | Only the encapsulating party chooses secret material |
| Implicit rejection | Invalid ciphertexts produce pseudorandom keys rather than errors |

The implicit rejection property prevents chosen-ciphertext attacks.

## 5. Interoperability

Pre-standard Kyber (code point 0x6399) is incompatible with final FIPS 203. NIST
modified algorithm details during standardization, making draft implementations
non-interoperable with the published standard.

## 6. Deprecation timeline

The final [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) Tables 2 and 4
describe the following schedule for the listed quantum-vulnerable public-key
families at their stated classical-security thresholds:

| Date | Status |
|------|--------|
| After 2030 | Listed quantum-vulnerable public-key families are deprecated under NIST standards and guidelines |
| After 2035 | Listed quantum-vulnerable public-key families are disallowed under NIST standards and guidelines |

This is not a blanket deadline for every organization or algorithm. IR 8547
also records earlier federal deadlines for specified systems and says that
migration timelines vary by use case. These dates reflect urgency around
harvest-now-decrypt-later (HNDL) threats targeting recorded encrypted sessions.
