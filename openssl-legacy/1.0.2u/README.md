# OpenSSL 1.0.2u compatibility binaries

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

## Checksums

[`SHA256SUMS`](SHA256SUMS) contains checksums for both executables.
