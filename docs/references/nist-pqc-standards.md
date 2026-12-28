# NIST Post-Quantum Cryptography Standards: FIPS 203, 204, 205

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Sources](README.md)

Source: <https://qramm.org/learn/nist-pqc-standards.html>
Retrieved: 2026-12-12

## Contents

1. [Overview](#1-overview)
2. [FIPS 203: ML-KEM](#2-fips-203-ml-kem)
3. [FIPS 204: ML-DSA](#3-fips-204-ml-dsa)
4. [FIPS 205: SLH-DSA](#4-fips-205-slh-dsa)
5. [Implementation timeline](#5-implementation-timeline)
6. [Algorithm comparison](#6-algorithm-comparison)
7. [Implementation guidance](#7-implementation-guidance)

## 1. Overview

In August 2024, NIST released three foundational post-quantum cryptography
standards addressing key exchange and digital signatures.

| Standard | Algorithm | Function | Foundation |
|----------|-----------|----------|------------|
| FIPS 203 | ML-KEM | Key Encapsulation | CRYSTALS-Kyber |
| FIPS 204 | ML-DSA | Digital Signatures | CRYSTALS-Dilithium |
| FIPS 205 | SLH-DSA | Digital Signatures | SPHINCS+ |

```mermaid
flowchart TD
    accTitle: Which standard defines each post-quantum operation
    accDescr: For key encapsulation, consult FIPS 203. The signature standards distinguish lattice-based ML-DSA in FIPS 204 from hash-based SLH-DSA in FIPS 205.
    Role{"Cryptographic operation"}:::focus -->|Key encapsulation| KEM["ML-KEM"]
    Role -->|Digital signature| Basis{"Signature family"}
    KEM --> Encapsulation["FIPS 203"]:::result
    Basis -->|Lattice| Lattice["ML-DSA under FIPS 204"]:::result
    Basis -->|Hash| Hash["SLH-DSA under FIPS 205"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## 2. FIPS 203: ML-KEM

**Purpose**: Replaces RSA and ECDH for secure key exchange

| Parameter Set | Security Category | Public Key | Ciphertext |
|---------------|-------------------|------------|------------|
| ML-KEM-512 | 1 | 800 bytes | 768 bytes |
| ML-KEM-768 | 3 | 1,184 bytes | 1,088 bytes |
| ML-KEM-1024 | 5 | 1,568 bytes | 1,568 bytes |

Based on Module Learning With Errors (MLWE) problem.

**Recommendation**: ML-KEM-768 provides optimal balance; ML-KEM-1024 suits
highest-security applications.

## 3. FIPS 204: ML-DSA

**Purpose**: Replaces RSA signatures and ECDSA

| Parameter Set | Security Category | Public Key | Signature |
|---------------|-------------------|------------|-----------|
| ML-DSA-44 | 2 | 1,312 bytes | 2,420 bytes |
| ML-DSA-65 | 3 | 1,952 bytes | 3,309 bytes |
| ML-DSA-87 | 5 | 2,592 bytes | 4,627 bytes |

Uses "Fiat-Shamir with Aborts" approach.

**Primary choice**: ML-DSA-65 offers Category 3 security (comparable to AES-192)
with strong performance.

## 4. FIPS 205: SLH-DSA

**Purpose**: Provides cryptographic diversity via fundamentally different security
foundation

| Characteristic | Value |
|----------------|-------|
| Parameter variants | 12 |
| Signature size | 7,856-49,856 bytes |
| Security basis | Hash function properties only |

**Strategic role**: Acts as backup if lattice-based algorithms face compromise;
larger signatures limit use in bandwidth-constrained scenarios.

## 5. Implementation timeline

| Year | Milestone |
|------|-----------|
| 2016 | Competition launched with 82 submissions |
| August 2024 | Standards published (FIPS 203, 204, 205) |
| 2025 | HQC backup algorithm and FALCON standard (FIPS 206) in development |
| 2030 | NIST deprecates RSA and elliptic curve cryptography |
| 2031 | Federal agencies must complete digital signature migration |
| 2035 | Disallowance of quantum-vulnerable public-key algorithms |

## 6. Algorithm comparison

| Feature | ML-KEM-768 | ML-DSA-65 | SLH-DSA-SHA2-128s |
|---------|-----------|----------|-------------------|
| Security Level | Category 3 | Category 3 | Category 1 |
| Public Key | 1,184 bytes | 1,952 bytes | 32 bytes |
| Signature/Ciphertext | 1,088 bytes | 3,309 bytes | 7,856 bytes |
| Speed | Fast | Fast | Slower |

## 7. Implementation guidance

### Four core steps

1. **Inventory**: Document all systems using RSA, ECDSA, ECDH, or Diffie-Hellman
2. **Prioritize**: Focus on data with long-term confidentiality needs and
   internet-exposed key exchanges
3. **Hybridize**: Combine classical algorithms with post-quantum ones during
   transition (e.g., X25519MLKEM768 in TLS 1.3)
4. **Test**: Validate performance impacts across bandwidth, storage, and processing

### Library support

| Library | PQC Support |
|---------|-------------|
| OpenSSL 3.5 | Native PQC (April 2025) |
| AWS-LC | Available |
| BoringSSL | Available |

**Key takeaway**: Organizations should begin migration planning immediately,
particularly those protecting sensitive data beyond 2030.
