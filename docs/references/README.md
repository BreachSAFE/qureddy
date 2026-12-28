# References

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Authoritative sources for QuReddy's data model and CBOM implementation.

## Contents

1. [Standards documents](#1-standards-documents)
2. [Runtime documents](#2-runtime-documents)
3. [Retrieval dates](#3-retrieval-dates)

## 1. Standards documents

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

| Document | Source | Covers |
|----------|--------|--------|
| [OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf](OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf) | [OWASP](https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf) | CBOM structure, primitives, evidence model |
| [cyclonedx-cbom-format-guide.md](cyclonedx-cbom-format-guide.md) | [qcecuring.com](https://www.qcecuring.com/blog/cyclonedx-cbom-format-guide) | `algorithmProperties`, `assetType` enum, validation |
| [fips-203-ml-kem.md](fips-203-ml-kem.md) | [brandefense.io](https://brandefense.io/pqc/standards/fips-203-ml-kem/) | ML-KEM parameter sets, security categories 1/3/5 |
| [nist-sp-800-131a-r3.md](nist-sp-800-131a-r3.md) | [NIST](https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd) | Algorithm transition guidance, 2030/2035 deadlines |
| [nist-pqc-standards.md](nist-pqc-standards.md) | [qramm.org](https://qramm.org/learn/nist-pqc-standards.html) | FIPS 203/204/205 comparison, implementation timeline |

## 2. Runtime documents

The Python references below are pinned to the CPython 3.15 documentation source and retained
locally because QuReddy's bounded subprocess and collector-lifecycle decisions depend on the
executor and process-shutdown contracts.

| Document | Local copy | Covers |
|---|---|---|
| [Python `concurrent.futures`](python-3.15/concurrent.futures.rst) | CPython 3.15 branch | `ThreadPoolExecutor`, future cancellation, shutdown, worker lifetime |
| [Python `subprocess`](python-3.15/subprocess.rst) | CPython 3.15 branch | `Popen`, `run`, timeout behavior, process cleanup, pipe handling |
| [Python 3.15 changes](python-3.15/whatsnew-3.15.rst) | CPython 3.15 branch | 3.15 subprocess wait behavior and runtime changes |
| [PEP 790](python-3.15/pep-0790.rst) | Python Enhancement Proposal | 3.15 release and maintenance schedule |

The retrieval manifest and SHA-256 digests are recorded in
[`python-3.15/README.md`](python-3.15/README.md).

## 3. Retrieval dates

Standards documents retrieved 2026-12-12. Python runtime documents retrieved 2026-12-17.
Re-fetch when the authoritative source changes.
