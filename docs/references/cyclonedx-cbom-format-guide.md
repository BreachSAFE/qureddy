# CycloneDX CBOM Format: Technical Guide

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Sources](README.md)

Source: <https://www.qcecuring.com/blog/cyclonedx-cbom-format-guide>
Retrieved: 2026-12-12

## Contents

1. [Document overview](#1-document-overview)
2. [Top-level structure](#2-top-level-structure)
3. [Cryptographic asset types](#3-cryptographic-asset-types)
4. [Quantum security integration](#4-quantum-security-integration)
5. [CBOM generation methods](#5-cbom-generation-methods)
6. [Validation approaches](#6-validation-approaches)

## 1. Document overview

This guide explains the CycloneDX v1.6+ standard for Cryptographic Bill of Materials
(CBOM), covering structure, asset types, quantum readiness support, generation
methods, and consumption patterns.

## 2. Top-level structure

Every CBOM follows a standardized format:

| Field | Description |
|-------|-------------|
| `bomFormat` | `CycloneDX` |
| `specVersion` | `1.6` or `1.7` for CBOM support |
| `serialNumber` | Unique document identifier |
| `version` | Document revision number |
| `metadata` | Timestamp, tools, component |
| `components` | Cryptographic assets |
| `dependencies` | Relationship graph |
| `compositions` | Completeness assertions |

## 3. Cryptographic asset types

The standard defines five primary crypto asset categories.

### 3.1 Algorithm

Represents specific cryptographic operations. The `primitive` field classifies the
algorithm type:

| Primitive | Examples |
|-----------|----------|
| `ae` (authenticated encryption) | AES-GCM, ChaCha20-Poly1305 |
| `block-cipher` | AES, Camellia |
| `stream-cipher` | ChaCha20, RC4 |
| `hash` | SHA-256, SHA-384, SHA3-256 |
| `mac` | HMAC-SHA256, CMAC |
| `signature` | ML-DSA, ECDSA, RSA-PSS |
| `kdf` | HKDF, PBKDF2, Argon2 |
| `kem` | ML-KEM, RSA-KEM |
| `pke` | RSA-OAEP, ElGamal |
| `key-agree` | ECDH, X25519, DH |
| `xof` | SHAKE128, SHAKE256 |
| `drbg` | CTR_DRBG, HMAC_DRBG |

### 3.2 Certificate

Represents X.509 certificates with fields for subject/issuer names, validity
periods, signing algorithms, and public key references.

### 3.3 Protocol

Defines cryptographic protocol configurations, particularly TLS versions with
specific cipher suites and algorithm combinations.

### 3.4 Related crypto material

Covers keys, initialization vectors, nonces, and other cryptographic material:

`private-key`, `public-key`, `secret-key`, `key-pair`, `ciphertext`, `signature`,
`digest`, `initialization-vector`, `nonce`, `seed`, `salt`, `shared-secret`, `tag`,
`password`

### 3.5 Crypto implementation

Represents cryptographic libraries or hardware modules with implementation type,
platform, and certification level information.

## 4. Quantum security integration

The standard incorporates NIST quantum security levels (0-5):

| Level | Description | Examples |
|-------|-------------|----------|
| 0 | Quantum vulnerable | RSA-2048, ECC P-256 |
| 1-2 | Transition algorithms | - |
| 3 | Post-quantum ready | ML-KEM-768, ML-DSA-65 |
| 5 | Highest security | ML-KEM-1024, ML-DSA-87 |

Components can be annotated with quantum vulnerability properties, enabling
automated risk assessment.

## 5. CBOM generation methods

| Method | Description |
|--------|-------------|
| Automated tools | Multi-method discovery: static analysis, binary scanning, network inspection |
| Open source | IBM CBOMkit (Java focus) |
| Manual | Python-based programmatic construction |
| CI/CD | Pipeline integration with validation and policy checks |

## 6. Validation approaches

```mermaid
flowchart TD
    accTitle: Three separate CBOM validation questions
    accDescr: A schema check covers document structure. Semantic checks cover relationships and consistency. A policy review applies the organization’s requirements to the inventory.
    Inventory["CycloneDX CBOM"]:::focus --> Schema["Schema validation"]
    Inventory --> Semantics["Semantic validation"]
    Inventory --> Policy["Policy validation"]
    Schema --> Shape["Valid structure?"]:::result
    Semantics --> Links["References resolve?"]:::result
    Policy --> Rules["Algorithms permitted?"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

| Type | Description |
|------|-------------|
| Schema validation | XML Schema and JSON Schema compliance (ajv, xmllint) |
| Semantic validation | Reference integrity, algorithm consistency, certificate chains |
| Policy validation | Minimum quantum security levels, algorithm bans, organizational compliance |
