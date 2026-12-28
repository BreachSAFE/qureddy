# Cryptography and CBOM sources

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Use the published standards to check an algorithm or inventory field.
The [QuReddy CBOM reference](../reference/cbom.md) describes what the CLI emits.

## Contents

1. [Primary sources](#1-primary-sources)
2. [Reading notes](#2-reading-notes)

## 1. Primary sources

```mermaid
flowchart TD
    accTitle: Which sources explain an algorithm in a CBOM
    accDescr: The CycloneDX material describes the asset fields. The algorithm standard identifies the parameter set and its role. Use both when interpreting an inventory entry.
    Entry["CBOM algorithm entry"]:::focus -->|Structure| CDX["CycloneDX guide"]
    Entry -->|Algorithm| NIST["NIST standard"]
    CDX --> Field["Asset type and primitive"]
    NIST --> Role["Parameter set and purpose"]
    Field --> Review["Interpret the recorded algorithm"]:::result
    Role --> Review
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

| Question | Primary source |
| --- | --- |
| How does CycloneDX represent an algorithm, certificate or protocol? | [CycloneDX 1.7 JSON reference](https://cyclonedx.org/docs/1.7/json/) |
| Which algorithm establishes a shared secret? | [FIPS 203 · ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) |
| Which algorithms sign and verify messages? | [FIPS 204 · ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) and [FIPS 205 · SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) |
| How does TLS combine X25519 with ML-KEM? | [RFC 10024 · Hybrid key agreement for TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html) |

## 2. Reading notes

The local summaries cover [CBOM fields](cyclonedx-cbom-format-guide.md),
[ML-KEM parameter sets](fips-203-ml-kem.md) and
[post-quantum algorithm families](nist-pqc-standards.md).
Use the primary sources above when checking conformance.

The [transition notes](nist-sp-800-131a-r3.md) describe an
[initial public draft of NIST SP 800-131A Rev. 3](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd).
Treat dates in that draft as proposals.
