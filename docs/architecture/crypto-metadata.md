# Canonical crypto metadata

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](../explanation/architecture.md)

## Contents

1. [Problem](#problem)
2. [Decision](#decision)
3. [Status contract](#status-contract)
4. [Pressure test](#pressure-test)

## Problem

Before issue #1333, scanners carried some NIST values while CBOM emitters
recomputed OIDs and classical strength from names. That allowed JSON, JSONL,
CBOM, and Rich projections to disagree, especially for hybrid groups,
certificate signatures, and failed IKE probes.

## Decision

| Option | Score | Steelman | Result |
|---|---:|---|---|
| A. Let each projection classify names | 3/10 | Each format can use its native library model | Duplicates registries and creates cross-format drift |
| B. Resolve only when building CBOM | 5/10 | Limits canonical model changes | JSON and JSONL cannot carry the same evidence-backed metadata |
| C. Resolve at canonical result finalization | 9/10 | Every projection consumes one typed value and identity hashes include it | Selected in `core.crypto_metadata` and `core.ids` |

The resolver consumes the shared OID registry, algorithm profiles, and reviewed
cipher-strength mapping. A composite TLS suite or hybrid group has no fabricated
whole-object OID. RSA and EC certificate signatures use the observed public-key
size when the signature name does not encode it.

```mermaid
flowchart TD
    accTitle: When QuReddy resolves crypto metadata
    accDescr: The resolver combines scanner records with reviewed metadata before hashing each record. Reports read the same finalized fields.
    records["Evidence and findings"] --> resolve["Resolve crypto metadata"]:::focus
    catalog["OIDs, profiles and strengths"] --> resolve
    resolve --> identity["Compute record identities"]
    identity --> scan["Finalized ScanResult"]:::result
    scan --> reports["JSON, JSONL, CBOM and Rich"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## Status contract

| Status | Meaning |
|---|---|
| `classified` | A reviewed OID, NIST category, or classical strength was resolved |
| `unclassified` | A crypto value was observed but the registries do not establish metadata |
| `not_applicable_composite` | The value is a packed suite or hybrid construction without one whole-object OID |
| `not_observed` | The probe did not establish a crypto fact, including a failed IKE probe |

Classical security level is a bit-strength value, not a NIST PQC category.
NIST level `0` means classical-only in the existing result contract; absent
values remain absent rather than becoming zero by default.

## Pressure test

Focused resolver and canonicalization checks cover standalone X25519, hybrid
X25519MLKEM768, RSA-2048 certificate signatures, composites, and failed probes.
The live acceptance matrix on issue #1333 used TLS `example.com` and `badssl.com`.
Both CBOM documents passed the local CycloneDX 1.7.2
plus semantic validator; JSON and JSONL finding metadata matched by finding
hash; symmetric constituents retained NIST level 0 or no category; and
X25519MLKEM768 retained classical 128/NIST 3 with no OID. A real failed public
IKE probe produced only `not_observed` records with no invented values, and a
real adapter fixture produced AES-256/classified and modp2048/unclassified
transform records. Rich4 remains a downstream projection and must consume these
fields without adding a second table.
