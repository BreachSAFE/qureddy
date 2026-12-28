# OpenSSL 1.0.2u compatibility binaries

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../docs/images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../docs/images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../../docs/README.md) › [Engineering](../../docs/engineering/README.md)

These macOS binaries are bundled with QuReddy so the default TLS scan can
inspect legacy cipher suites without downloading a runtime at scan time.

- Version: OpenSSL 1.0.2u
- Purpose: evidence collection only; never use for production cryptography
- Source: <https://www.openssl.org/source/old/1.0.2/openssl-1.0.2u.tar.gz>
- Build flags: `enable-weak-ssl-ciphers enable-ssl2 enable-ssl3 enable-ssl3-method`

The binaries are platform-specific Mach-O executables. Linux and container
deployments build the equivalent helper in `Dockerfile`; Windows discovery
continues to use a locally installed Windows executable.

## Contents

1. [Apple Silicon binary](#apple-silicon-binary)
2. [Intel binary](#intel-binary)
3. [Checksums](#checksums)

## Apple Silicon binary

[`arm64/bin/openssl`](arm64/bin/openssl) is the macOS Apple Silicon
executable.

## Intel binary

[`x86_64/bin/openssl`](x86_64/bin/openssl) is the macOS Intel executable.

```mermaid
flowchart TD
    accTitle: Choose the macOS compatibility binary
    accDescr: Match the Mac architecture to the bundled binary and verify the checksum before using it for legacy protocol evidence.
    Platform{"Mac architecture"}:::focus
    Platform -->|Apple Silicon| Arm["ARM64 binary"]
    Platform -->|Intel| Intel["x86_64 binary"]
    Arm --> Verify["Compare the published checksum"]
    Intel --> Verify
    Verify -->|Match| Scope["Compatibility evidence only"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

## Checksums

[`SHA256SUMS`](SHA256SUMS) contains checksums for both executables.
