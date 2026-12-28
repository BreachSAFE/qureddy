# Legacy OpenSSL compatibility helper

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Architecture](README.md)

A server can negotiate TLS 1.3 and still accept 3DES from an older client.
QuReddy uses **OpenSSL 3.5.x** for its primary TLS checks and an isolated
**OpenSSL 1.0.2u** helper to check older cipher suites. The Docker image
includes both runtimes.

[![QuReddy checks one TLS endpoint through two paths. Teal shows the primary OpenSSL 3.5.x runtime and amber shows the isolated OpenSSL 1.0.2u helper.](../diagrams/scanners/dual-openssl.svg)](../diagrams/scanners/dual-openssl.svg)

## Contents

1. [How the scan works](#how-the-scan-works)
2. [Coverage and limits](#coverage-and-limits)
3. [Provenance](#provenance)

## How the scan works

During [a TLS scan](../how-to/scan-tls.md), QuReddy runs the two sets of
legacy protocol checks alongside certificate collection. The
[collector](../../src/qureddy/scanners/tls/_optional_axes.py) combines the
observations in a consistent order for Rich, JSON, JSONL and CycloneDX reports.

<details>
<summary>Trace the scan when the legacy helper is unavailable</summary>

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

</details>

## Coverage and limits

**If the helper is missing**, QuReddy continues the scan and warns that
legacy cipher coverage is incomplete. A failed handshake alone cannot
establish that the endpoint rejects the cipher.

- **Legacy ciphers.** The helper recognizes SSLv3 and TLS 1.0–1.2 cipher
  names from the RC4, DES, 3DES, export, NULL, IDEA, SEED, GOST and SRP families.
- **STARTTLS.** The helper supports SMTP, POP3, IMAP, FTP and XMPP.
  QuReddy uses the primary runtime for LDAP, PostgreSQL and MySQL.
  See [all 14 STARTTLS profiles](../reference/starttls-profiles.md#3-profile-catalog).

## Provenance

- Source: <https://www.openssl.org/source/old/1.0.2/openssl-1.0.2u.tar.gz>
- SHA-256: `ecd0c6ffb493dd06707d38b14bb4d8c2288bb7033735606569d8f90f89669d16`
- Release: 20 December 2019; OpenSSL 1.0.2 is end-of-life.

[Dockerfile.openssl-runtime](../../Dockerfile.openssl-runtime) builds the
runtimes for each target architecture. The [QuReddy image](../../Dockerfile)
copies both from a digest-pinned image. Only the primary runtime is on `PATH`.

| Runtime | Docker executable | Environment variable |
| --- | --- | --- |
| OpenSSL 3.5.x LTS (minimum 3.5.8) | `/opt/openssl/bin/openssl` | `QUREDDY_OPENSSL` |
| OpenSSL 1.0.2u | `/opt/openssl-legacy/bin/openssl` | `QUREDDY_LEGACY_OPENSSL` |

On macOS, the [resolver](../../src/qureddy/scanners/tls/openssl_probe/resolver.py)
looks for an architecture-specific helper in the wheel or
[source tree](../../openssl-legacy/1.0.2u/) before checking other local
installations. Set `QUREDDY_LEGACY_OPENSSL` to select a specific executable.
Use this end-of-life version only for compatibility checks.
