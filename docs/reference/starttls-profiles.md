# TLS service profiles

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/branding/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/branding/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

`qureddy scan tls` accepts direct TLS and 14 explicit upgrade modes.
Choose the [listener’s mode](#3-profile-catalog), then check the
[negotiated evidence](#4-evidence-contract). The [recorded results](#31-recorded-starttls-results)
describe earlier runs.

## Contents

1. [Scope](#1-scope)
2. [Select the connection mode](#2-select-the-connection-mode)
3. [Profile catalog](#3-profile-catalog)
   - [3.1 Recorded STARTTLS results](#31-recorded-starttls-results)
   - [3.2 PostgreSQL comparison](#32-postgresql-comparison)
   - [3.3 SMTP handshake](#33-smtp-handshake)
4. [Evidence contract](#4-evidence-contract)
5. [Failure and coverage states](#5-failure-and-coverage-states)
6. [Related references](#6-related-references)

## 1. Scope

Direct TLS starts with a TLS handshake. STARTTLS begins with an application
protocol exchange that upgrades the connection to TLS. Select the mode
explicitly. For example, use `postgres` when the database expects a
PostgreSQL SSLRequest before the TLS handshake.

[![Direct TLS begins with a ClientHello. PostgreSQL first requires an SSLRequest. SMTP uses EHLO and STARTTLS. Each route produces a ScanResult for the requested exports.](../diagrams/reporting/tls-scan-reports.svg)](../diagrams/reporting/tls-scan-reports.svg)

The server must accept an upgrade before TLS can begin. A PostgreSQL
[`SSLRequest`](https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-SSL)
expects `S` for acceptance. SMTP uses a [`220` response to STARTTLS](https://www.rfc-editor.org/rfc/rfc3207.html#section-4).
Inspect the [evidence and coverage](#4-evidence-contract) to see which
probes completed. The saved scores below describe earlier configurations.

## 2. Select the connection mode

Use the service’s actual port. `scan tls` defaults to port 443 even with
`--starttls`. QuReddy never infers the mode from the port. Replace the
example hostname with an authorized directory server. The first command
requests an LDAP upgrade and the second starts TLS immediately.

```sh
qureddy scan tls directory.example.org:389 --starttls ldap
qureddy scan tls directory.example.org:636
```

The [connection builder](../../src/qureddy/scanners/tls/connection.py)
passes the selected value to OpenSSL `s_client -starttls`. When SNI is
present, it passes `-servername`. Both XMPP modes also use that name as
`-xmpphost`. For an IP target that requires a server name, supply `--sni`.
The server name selects the virtual host. A certificate in this
inventory alone cannot establish trust or a hostname match.

## 3. Profile catalog

[See all 14 upgrades on the architecture map](../architecture/README.md#scanner-and-service-map)
or [choose a command with an example port](../../README.md#32-all-14-starttls-modes).

Use the [`StartTLSMode`](../../src/qureddy/core/vocabulary.py) value
for the listener. Omit `--starttls` for a listener that expects TLS
immediately, including implicit FTPS or a direct TLS PostgreSQL service.

| Service | `--starttls` value | Exchange before TLS |
| --- | --- | --- |
| SMTP | `smtp` | EHLO and STARTTLS |
| LMTP | `lmtp` | LHLO and STARTTLS |
| IMAP | `imap` | IMAP greeting and STARTTLS |
| POP3 | `pop3` | POP3 greeting and STLS |
| ManageSieve | `sieve` | ManageSieve greeting and STARTTLS |
| NNTP | `nntp` | NNTP greeting and STARTTLS |
| PostgreSQL | `postgres` | PostgreSQL SSLRequest |
| MySQL | `mysql` | Capability exchange and CLIENT_SSL |
| XMPP client to server | `xmpp` | Client XML stream and STARTTLS |
| XMPP server to server | `xmpp-server` | Federation XML stream and STARTTLS |
| IRC | `irc` | IRC STARTTLS exchange |
| FTP | `ftp` | AUTH TLS on the control channel |
| LDAP | `ldap` | LDAP StartTLS extended request |
| Telnet | `telnet` | Telnet TLS option |

### 3.1 Recorded STARTTLS results

The eight loopback results used QuReddy 0.9.41. The six service results
used 0.10.3. Each grade applies to the endpoint configuration at the
time of that run. The original CBOMs and their manifest are absent from
this repository, so the values below cannot be independently checked here.

| `--starttls` | Evidence | TLS versions | QuScore |
| --- | --- | --- | --- |
| `smtp` | Saved service report | 1.0, 1.1, 1.2, 1.3 | **725 (B)** |
| `lmtp` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `imap` | Saved service report | 1.2, 1.3 | **610 (C)** |
| `pop3` | Saved service report | 1.2, 1.3 | **610 (C)** |
| `sieve` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `nntp` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `postgres` | Development database | 1.3 | **799 (A)** |
| `mysql` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `xmpp` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `xmpp-server` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `irc` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `ftp` | Saved service report | 1.2, 1.3 | **635 (C)** |
| `ldap` | Saved service report | 1.2, 1.3 | **695 (C)** |
| `telnet` | Loopback fixture | 1.2, 1.3 | **775 (A)** |

For a new run, read `qureddy:target.starttls_mode` in the
[CBOM metadata](cbom.md#3-metadata). A graded result includes
`qureddy:scan.quscore` and `qureddy:scan.quscore_rating`. Read the
TLS versions from the [protocol components](cbom.md#protocols).

### 3.2 PostgreSQL comparison

We added `X25519MLKEM768` to [`ssl_groups`](https://www.postgresql.org/docs/current/runtime-config-connection.html#GUC-SSL-GROUPS)
in a separate PostgreSQL 19 lab. The same QuReddy build measured the
same listener twice. TLS 1.3, `TLS_AES_256_GCM_SHA384` and the ML-DSA-87
certificate stayed the same.

| Before · X25519 | After · X25519MLKEM768 |
| --- | --- |
| [![QuScore 590 D before the change](../images/screenshots/postgres-before.png)](../images/screenshots/postgres-before.png) | [![QuScore 675 C after the change](../images/screenshots/postgres-after.png)](../images/screenshots/postgres-after.png) |

| Scoring factor | Before | After |
| --- | ---: | ---: |
| Base | 300 | 300 |
| Key exchange | 40 | 125 |
| TLS version | 140 | 140 |
| Cipher suite | 110 | 110 |
| Certificate | 0 | 0 |
| **QuScore** | **590 (D)** | **675 (C)** |

Both runs saved the same certificate. The scoring output reported
`Leaf certificate signature unavailable` in both runs and awarded zero
certificate points. The entire 85-point change came from key exchange.

### 3.3 SMTP handshake

This saved OpenSSL excerpt records a verified connection to
`smtp.gmail.com:587`. The SMTP grade in §3.1 comes from a separate
QuReddy report.

```text
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=smtp.gmail.com
Verification: OK
Verified peername: smtp.gmail.com
Negotiated TLS1.3 group: X25519MLKEM768
```

## 4. Evidence contract

The selected mode records what the client requested. Check the negotiated
evidence before concluding that TLS started. For example, an SMTP target
can retain `starttls_mode = smtp` even when the connection fails.

| Where to look | What it establishes |
| --- | --- |
| `target.host`, `target.port` and `target.sni` | Endpoint and requested server name |
| `scan.transport_mode` and `summary.transport_mode` | `direct` or the exact upgrade mode |
| `target.starttls_mode` and `scan.starttls_mode` | Requested upgrade, omitted for direct TLS |
| `dependencies[]` | Local OpenSSL executables and versions |
| `evidence[]` | Per-probe observations, including the negotiated version, group and cipher when available |
| `coverage[]` | Which checks ran and the reason for each gap |
| `summary.quscore.factors` | Contributions to a [TLS endpoint grade](../reporting/quscore.md#4-scoring-pillars) when assessed |

For example, to review a saved `scan.json`, compare the requested mode
with the negotiated records and the checks that did not run.

```sh
jq '{
  mode: .scan.transport_mode,
  negotiated: [.evidence[] | select(.observation_type == "negotiated")
    | {id, protocol_version, negotiated_group, cipher_suite}],
  skipped: [.coverage[]? | select(.state == "not_run")
    | {collector, runtime, scope, reason}]
}' scan.json
```

For a verified SMTP connection with a certificate and hostname check,
use [`scan email HOST:PORT`](cli.md#smtp-server-targets). The
[recorded SMTP handshake](#33-smtp-handshake) above shows the independent
OpenSSL identity check.

## 5. Failure and coverage states

Each OpenSSL handshake performs its own application upgrade. Group and
cipher suite probes use separate connections. If the first
[certificate fetch](../../src/qureddy/scanners/tls/cert_probe.py) returns
no certificates, the TLS 1.2 retry keeps the same upgrade mode.
The native cipher selector requires direct TLS and cannot reuse an
upgraded OpenSSL connection.

Read `collector` and `reason` together on [coverage receipts](json-schema.md#51-coverage-receipts)
with `state = not_run`.

| Collector | Reason | Interpretation |
| --- | --- | --- |
| `tls.tls13_ciphersuite_sweep` or `tls.legacy_cipher_sweep` | `target_unreachable` | Every primary probe failed before connecting. QuReddy skipped the additional sweeps and certificate fetch. |
| `tls.native_excluded_suites` | `native_selector_requires_direct_tls` | The native probe cannot run for any STARTTLS mode. |
| `tls.legacy_cipher_sweep` | `skipped_by_request` | The operator used `--skip-legacy-openssl`. |
| `tls.legacy_cipher_sweep` | `runtime_unavailable` | The optional OpenSSL helper was unavailable. |
| `tls.legacy_cipher_sweep` | `starttls_unsupported_by_runtime` | The helper cannot perform the requested upgrade. |
| `tls.legacy_cipher_sweep` | `xmpphost_unsupported_by_runtime` | The XMPP request needs `-xmpphost`, which the helper lacks. |

QuReddy permits the optional [OpenSSL 1.0.2 helper](https://docs.openssl.org/1.0.2/man1/s_client/#options)
for `smtp`, `pop3`, `imap` and `ftp`. It also permits `xmpp` when SNI
is absent. When the primary probes reach the service, the primary runtime
can continue even if QuReddy skips the helper. For a missing, disabled
or incompatible helper, the
[collector](../../src/qureddy/scanners/tls/_optional_axes.py) records a
`not_testable` observation for `tls.legacy.protocol`. This leaves the
[clean legacy bonus](../reporting/quscore.md#clean-legacy-bonus-max-30) at zero.

A failed OpenSSL invocation alone cannot establish a server refusal.
Check the [failure category](failure-categories.md#1-category-table) and
per-probe evidence. A skipped probe cannot establish that the service
rejected a suite.

## 6. Related references

- [CLI reference](cli.md)
- [JSON output reference](json-schema.md)
- [CBOM reference](cbom.md)
- [Scanner contract](scan-contract.md)
