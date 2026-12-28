# How QuReddy combines two OpenSSL runtimes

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

## Contents

1. [How the scan works](#how-the-scan-works)
2. [Coverage and limits](#coverage-and-limits)
3. [Provenance](#provenance)

## How the scan works

[![QuReddy checks one TLS endpoint through two paths. Teal shows the primary OpenSSL 3.5.x runtime and amber shows the isolated OpenSSL 1.0.2u helper.](../diagrams/scanners/dual-openssl.svg)](../diagrams/scanners/dual-openssl.svg)

The [Docker build](../../README.md#31-tls-and-legacy-cryptography) provides **179 candidate
suites** across TLS 1.0–1.2 (176) and TLS 1.3 (3). The number a given
server accepts depends on the listener and the client it sees.

1. **Collect in parallel.** After the primary probes reach the service,
   [`collect_optional_axes`](../../src/qureddy/scanners/tls/_optional_axes.py)
   schedules the primary runtime’s legacy sweep, certificate collection,
   TLS 1.3 suite checks and, when available, a separate compatibility sweep.
2. **Record each outcome.** [`collect_legacy_lane`](../../src/qureddy/scanners/tls/_collection.py)
   records a `tls.legacy.protocol` observation for each version tested and
   a `tls.legacy.cipher` observation for each accepted suite.
3. **Merge in a fixed order.** `_merge_results` appends primary sweep
   results, compatibility results, certificate evidence and TLS 1.3 suite
   evidence in that order, regardless of which task finished first.
   The [report writers](architecture.md#choose-a-report-format) share the result.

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

Both OpenSSL runtimes completed the
[BadSSL TLS 1.0 sweep](architecture.md#from-a-badssl-handshake-to-defectdojo).
If a sweep times out after accepting a suite, the finding still identifies
that suite. **Partial** means the collector did not finish trying the others.

[![A complete sweep finished. A partial sweep timed out after an acceptance. A failed sweep timed out before an acceptance. A skipped sweep records not_run and a reason.](../diagrams/architecture/tls-coverage.svg)](../diagrams/architecture/tls-coverage.svg)

To compare the two runtimes in a [saved TLS report](../how-to/scan-tls.md),
run this command alongside `scan.json` with [jq](https://jqlang.org/).

```sh
jq -r '.coverage[] | select(.collector == "tls.legacy_cipher_sweep") |
  [.runtime, .scope, .state, .reason] | @tsv' scan.json
```

- **Missing or disabled helper.** QuReddy continues with the primary
  runtime. Look for `runtime_unavailable` or `skipped_by_request` in
  `coverage[]`. For STARTTLS, either gap prevents an
  [A+ grade](../quscore.md#3-score-range-and-qurating). Direct TLS
  requires three conclusive rejections even when the helper is absent.
- **Legacy ciphers.** The helper recognizes SSLv3 and TLS 1.0–1.2 cipher
  names from the RC4, DES, 3DES, export, NULL, IDEA, SEED, GOST and SRP families.
- **STARTTLS.** The helper supports SMTP, POP3, IMAP and FTP. XMPP works
  without SNI. When XMPP needs `-xmpphost`, QuReddy records
  `xmpphost_unsupported_by_runtime`. The primary runtime handles the
  remaining [STARTTLS profiles](../reference/starttls-profiles.md#5-failure-and-coverage-states),
  including LDAP, PostgreSQL and MySQL.
- **PostgreSQL coverage.** The [archived `quscore-v1` reports](../quscore.md#clean-legacy-bonus-max-30)
  earned a 30-point bonus for three conclusive rejections from the primary
  runtime. In TLS v2, [the STARTTLS exception](../reference/starttls-profiles.md#5-failure-and-coverage-states)
  can establish A+ eligibility when the helper lacks the upgrade mode.
  It adds no points.

## Provenance

The helper uses the [OpenSSL 1.0.2u source archive](https://www.openssl.org/source/old/1.0.2/openssl-1.0.2u.tar.gz)
released on 20 December 2019. The runtime build verifies its SHA-256 digest
`ecd0c6ffb493dd06707d38b14bb4d8c2288bb7033735606569d8f90f89669d16`.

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
