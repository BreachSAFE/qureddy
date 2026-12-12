# Legacy OpenSSL compatibility helper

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

The Docker build compiles this source for the target architecture and exposes
the binary at `/opt/openssl-legacy/bin/openssl` through
`QUREDDY_LEGACY_OPENSSL`. The normal `QUREDDY_OPENSSL` remains the supported
OpenSSL 3.5.x LTS series (minimum 3.5.8).

On macOS, the native helper is installed at
`/opt/homebrew/opt/openssl@1.0/bin/openssl`. QuReddy checks this machine-level
location before its application-managed cache, so the runtime is easy to find
and is not silently tied to an app cache. The architecture-matched static
helpers are also published as SHA-256-pinned QuReddy release assets for
manual installation in offline environments. Set `QUREDDY_LEGACY_OPENSSL`
to select a specific executable.

During a scan, the modern legacy-protocol lane, the OpenSSL 1.0.2u
compatibility lane, and certificate collection execute concurrently. Results
are merged in deterministic order so JSON, JSONL, CBOM, and Rich projections
remain reproducible while the network probes do not unnecessarily wait on one
another.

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
