# NIST SP 800-131A Rev. 3: Transitioning Cryptographic Algorithms and Key Lengths

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Sources](README.md)

Source: <https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd>
Retrieved: 2026-12-12

## Contents

1. [Publication details](#1-publication-details)
2. [Algorithm transitions](#2-algorithm-transitions)
3. [Deprecated algorithms](#3-deprecated-algorithms)
4. [Security strength migration](#4-security-strength-migration)
5. [Quantum-resistant guidance](#5-quantum-resistant-guidance)

## 1. Publication details

| Field | Value |
|-------|-------|
| Status | Initial Public Draft (IPD) |
| Date Published | October 21, 2024 |
| Comment Period | Closed (was due December 4, 2024) |
| Authors | Elaine Barker and Allen Roginsky (NIST) |
| DOI | <https://doi.org/10.6028/NIST.SP.800-131Ar3.ipd> |

## 2. Algorithm transitions

The document addresses defining and implementing appropriate key-management
procedures, using algorithms that adequately protect sensitive information.

Key proposals:

| Algorithm | Action |
|-----------|--------|
| ECB | Retire as a confidentiality mode |
| DSA | Discontinue for digital signature generation |

```mermaid
flowchart TD
    accTitle: Two proposals in the October 2024 initial public draft
    accDescr: The October 2024 draft proposed retiring ECB for confidentiality and discontinuing DSA for signature generation.
    Draft["October 2024 draft proposals"]:::focus -->|Confidentiality| Mode["ECB mode"]
    Draft -->|Digital signatures| Sign["DSA"]
    Mode --> Retire["Retire this mode"]:::result
    Sign --> Stop["End signature generation"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## 3. Deprecated algorithms

| Category | Deprecated |
|----------|------------|
| Confidentiality modes | ECB |
| Digital signatures | DSA (generation) |
| Hash functions | SHA-1, 224-bit hash functions (retirement schedule proposed) |

## 4. Security strength migration

The guidance discusses transitioning from 112-bit to 128-bit security strength,
reflecting evolving cryptographic standards.

## 5. Quantum-resistant guidance

The revision introduces guidance on adopting quantum-resistant algorithms for:

- Digital signatures
- Key establishment operations

## Topics covered

- Digital signatures
- Encryption
- Key management
- Message authentication
- Random number generation
- Secure hashing
