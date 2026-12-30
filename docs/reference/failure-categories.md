# Failure category reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

Use `summary.failure_category` and `scan.status` to interpret the
[process exit code](exit-codes.md#2-the-codes). A probe can fail while the
scan completes. The table gives the exit code when a category is the reason
the scan failed. Probe-only categories never decide the exit code on their own.

## Contents

1. [Category table](#1-category-table)
2. [SSH failure mapping](#2-ssh-failure-mapping)
3. [TLS retry allowlist](#3-tls-retry-allowlist)
4. [Retry behavior](#4-retry-behavior)
5. [JSON and CBOM locations](#5-json-and-cbom-locations)
6. [Related documentation](#6-related-documentation)

## 1. Category table

| Value | Exit | Retryable | Meaning |
| --- | --- | --- | --- |
| `local_openssl_missing` | `3` | no | No OpenSSL executable resolved |
| `local_openssl_broken` | `3` | no | The selected executable or its linked runtime failed capability inspection |
| `local_openssl_version_unreadable` | `3` | no | Version output did not match supported OpenSSL syntax |
| `local_openssl_is_libressl` | `3` | no | The selected binary identified itself as LibreSSL |
| `local_openssl_too_old` | `3` | no | OpenSSL falls below the [minimum supported release](../../src/qureddy/scanners/tls/openssl_probe/_constants.py) |
| `local_openssl_version_mismatch` | `3` | no | The OpenSSL executable or linked library is outside the [supported LTS series](../../src/qureddy/scanners/tls/openssl_probe/_constants.py) |
| `local_openssl_lacks_group` | `3` | no | OpenSSL does not list `X25519MLKEM768` as a TLS 1.3 group |
| `local_openssl_lacks_ciphersuite` | probe only | no | Local OpenSSL rejected the TLS 1.3 ciphersuite option or candidate before connecting |
| `local_ike_scan_missing` | `3` | no | `ike-scan` was unavailable or could not bind the local source port |
| `local_ike_scan_broken` | `3` | no | The local `ike-scan` executable could not run or failed its capability check |
| `ike_probe_timeout` | `2` | no | A bounded IKE subprocess exceeded its deadline |
| `ike_target_no_response` | probe only | no | `ike-scan` finished without a response from the target |
| `ike_output_limit` | `2` | no | Combined `ike-scan` output exceeded the configured byte limit |
| `ike_output_malformed` | `2` | no | Completed `ike-scan` output could not be interpreted safely |
| `target_scan_failed` | `2` | no | The scanner caught a typed target failure without a more specific category |
| `target_connect_failed` | `2` | yes for `scan tls` | DNS, TCP connection, route, refusal, or timeout failure |
| `tls_handshake_failed` | `2` | yes for `scan tls` | TLS handshake failed without a more specific classification |
| `tls_certificate_verification_failed` | `2` | no | SMTP certificate trust or server identity check failed |
| `smtp_starttls_not_advertised` | `2` | no | The SMTP server omitted required STARTTLS from EHLO |
| `smtp_protocol_failed` | `2` | no | SMTP protocol error, including rejection of an advertised upgrade |
| `sni_required_or_wrong` | `2` | no | Target rejected missing or incorrect SNI |
| `middlebox_or_mtu_failure` | `2` | yes | Connection reset, premature close, broken pipe, or MTU related failure |
| `parse_no_group` | `2` | yes | Successful OpenSSL output omitted a parseable group |
| `parse_ambiguous` | `2` | no | Response contained conflicting group evidence or a malformed SSH KEXINIT |
| `unexpected_group` | `2` | no | TLS selected a group other than the requested group |

An [SMTP server check](cli/smtp.md#smtp-server-targets) makes one attempt. A
failed leaf inventory can appear in coverage after a successful connection
without changing the scan's exit code.

For [IKE](../how-to/scan-ike.md#5-interpret-the-result), silence alone yields
`scan.status = no_response`. A rejection notification without an accepted
exchange or scan failure yields `rejected`. Both exit `0` with
`summary.failure_category = null` and `unknown` readiness. A subprocess
deadline that ends the scan as `ike_probe_timeout` exits `2`. A local
dependency failure takes precedence and exits `3`.

## 2. SSH failure mapping

The SSH probe maps socket and timeout causes to `target_connect_failed`.
Malformed identification or KEXINIT responses map to `parse_ambiguous`.

SSH exposes no retry options. An operator or calling system
may invoke the command again, but QuReddy does not retry SSH internally.

## 3. TLS retry allowlist

`--retry-on` accepts only:

```text
target_connect_failed
tls_handshake_failed
middlebox_or_mtu_failure
parse_no_group
```

Unknown categories and non-retryable categories fail argument validation with
exit `4`. Local capability failures are not retryable because waiting does not
change the selected OpenSSL installation.

## 4. Retry behavior

The first TLS probe result selects the triggering category. QuReddy retries
only when that category is in both the built-in allowlist and the operator's
`--retry-on` set.

[![An additional attempt requires a failure in the TLS allowlist, a matching operator selection and at least one retry remaining.](../diagrams/reference/tls-retries.svg)](../diagrams/reference/tls-retries.svg)

<details>
<summary>When the first TLS attempt can trigger a retry</summary>

```mermaid
flowchart TD
    accTitle: When the first TLS attempt can trigger a retry
    accDescr: An additional attempt requires a failure in the TLS allowlist, a matching operator selection and at least one retry remaining.
    Attempt["First TLS probe"]:::focus --> Allowed{"Retryable failure?"}
    Allowed -->|No| Stop["Keep the first result"]
    Allowed -->|Yes| Selected{"Listed in --retry-on?"}
    Selected -->|No| Stop
    Selected -->|Yes| Budget{"Retries available?"}
    Budget -->|No| Stop
    Budget -->|Yes| Delay["Wait for the configured delay"]
    Delay --> Repeat["Run the next attempt"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

QuReddy checks the category after each attempt. It stops when a probe
succeeds, the failure falls outside the selected categories or the retry
budget runs out. A different failure can still qualify if you selected both
categories.

`--retries` accepts `0..3`. `--retry-delay` accepts `0.0..10.0` seconds.
Supplying a positive retry count without `--retry-on` exits `4`.

## 5. JSON and CBOM locations

JSON can contain a category in:

- `scan.status`;
- `summary.failure_category`;
- `coverage[].failure_category`;
- `dependencies[].failure_category`;
- `evidence[].failure_category`;
- `evidence[].probe_result.failure_category`.

The summary is the canonical top-level reason. More specific records preserve
where the failure arose.

CBOM stores the scan state in CycloneDX metadata properties:

```text
qureddy:scan.status
qureddy:scan.failure_category
```

The failure property is absent when no top-level failure category exists.

## 6. Related documentation

- [CLI options](cli.md)
- [Exit codes](exit-codes.md)
- [JSON output](json-schema.md)
- [CBOM output](cbom.md)
- [Install and troubleshoot](../how-to/install.md)
