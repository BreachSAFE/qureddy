# Legacy OpenSSL compatibility helper

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../README.md) › [Documentation](../../README.md) › [Scanners](../README.md)

QuReddy keeps OpenSSL 1.0.2u as an isolated compatibility helper for the
default legacy-cipher and STARTTLS evidence collection lane. It is not the
production TLS implementation and is not placed on `PATH`.

## Contents

1. [Provenance](#provenance)
2. [Coverage and limits](#coverage-and-limits)

## Provenance

- Source: <https://www.openssl.org/source/old/1.0.2/openssl-1.0.2u.tar.gz>
- SHA-256: `ecd0c6ffb493dd06707d38b14bb4d8c2288bb7033735606569d8f90f89669d16`
- Release: 20 December 2019; OpenSSL 1.0.2 is end-of-life.

`Dockerfile.openssl-runtime` compiles this source once per target architecture
and publishes the verified multi-architecture runtime as
`ghcr.io/breachsafe/qureddy-openssl-runtime:3.5.8-1.0.2u`. The normal
Qureddy image copies that pinned runtime; it does not compile OpenSSL. The
legacy binary is exposed at `/opt/openssl-legacy/bin/openssl` through
`QUREDDY_LEGACY_OPENSSL`, while `QUREDDY_OPENSSL` remains the supported
OpenSSL 3.5.x LTS series (minimum 3.5.8).

On macOS, the architecture-matched helper is shipped from the Qureddy
repository under `openssl-legacy/1.0.2u/` and is included in the wheel under
`qureddy/_vendor/openssl-legacy/`. The same binaries are published as
SHA-256-pinned Qureddy release assets for offline installation. QuReddy checks
the packaged/source-tree helper before optional machine-level locations. Set
`QUREDDY_LEGACY_OPENSSL` to select a specific executable.

During a scan, the modern legacy-protocol lane, the OpenSSL 1.0.2u
compatibility lane, and certificate collection execute concurrently. Results
are merged in deterministic order so JSON, JSONL, CBOM, and Rich projections
remain reproducible while the network probes do not unnecessarily wait on one
another.

```mermaid
flowchart TD
    accTitle: How QuReddy combines TLS evidence
    accDescr: Modern protocol probes, the optional compatibility helper and certificate collection contribute to a single ordered result. A missing helper leaves a coverage warning.
    scan["TLS scan"]:::focus --> modern["Modern OpenSSL probes"]
    scan --> helper{"Legacy helper available?"}
    scan --> cert["Certificate collection"]
    helper -->|Yes| legacy["Compatibility probes"]
    helper -->|No| warning["Incomplete coverage warning"]
    modern --> merge["Ordered scan result"]:::result
    legacy --> merge
    warning --> merge
    cert --> merge
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## Coverage and limits

The helper exposes legacy SSLv3/TLS 1.0–1.2 cipher names, including RC4, DES,
3DES, export, NULL, IDEA, SEED, GOST, and SRP families. Its `s_client`
STARTTLS support is limited to SMTP, POP3, IMAP, FTP, and XMPP. It does not
implement the LDAP, PostgreSQL, or MySQL STARTTLS modes used by newer QuReddy
probes.

Use its output as compatibility evidence only. Do not use it as a cryptographic
library, and do not infer that a failed legacy handshake proves a protocol is
safe. If the helper is unavailable, the scan continues but warns that legacy
cipher coverage is incomplete.
