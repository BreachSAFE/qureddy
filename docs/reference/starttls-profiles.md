# TLS service profiles

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

`qureddy scan tls` accepts direct TLS and 14 explicit upgrade modes.
Choose the [listener’s mode](#3-profile-catalog), then check the
[negotiated evidence](#4-evidence-contract). The [recorded results](#31-recorded-starttls-results)
include a CBOM for every mode.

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

[![Direct TLS begins with a ClientHello. PostgreSQL first requires an SSLRequest. SMTP uses EHLO and STARTTLS. Each route produces a ScanResult for the requested exports.](../images/tls-scan-reports.svg)](../images/tls-scan-reports.svg)

The server must accept an upgrade before TLS can begin. A PostgreSQL
[`SSLRequest`](https://www.postgresql.org/docs/current/protocol-flow.html#PROTOCOL-FLOW-SSL)
expects `S` for acceptance. SMTP uses a [`220` response to STARTTLS](https://www.rfc-editor.org/rfc/rfc3207.html#section-4).
Inspect the [evidence and coverage](#4-evidence-contract) to see which
probes completed. The saved scores below describe the lab configurations.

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
or [find the mode and typical port](../../README.md#32-all-14-starttls-modes).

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

The 14 archived CBOMs use endpoint grading. The
[current TLS method](../quscore.md#2-how-do-i-read-my-grade) grades one
observed path and omits the legacy bonus.

The PostgreSQL, MySQL and GreenMail rows use local servers. Nine
loopback fixtures perform the protocol upgrade and then use the same
TLS configuration. Their scores describe that shared configuration.
Select a mode to inspect its CycloneDX evidence.

| Mode and CBOM | Server | TLS versions | Key exchange | QuScore |
| --- | --- | --- | --- | ---: |
| [`smtp`](../samples/starttls/smtp.cdx.json) | GreenMail | 1.2, 1.3 | `X25519` | **590 (D)** |
| [`lmtp`](../samples/starttls/lmtp.cdx.json) | Loopback fixture | 1.2, 1.3 | `X25519MLKEM768` | **695 (C)** |
| [`imap`](../samples/starttls/imap.cdx.json) | GreenMail | 1.2, 1.3 | `X25519` | **590 (D)** |
| [`pop3`](../samples/starttls/pop3.cdx.json) | GreenMail | 1.2, 1.3 | `X25519` | **590 (D)** |
| [`sieve`](../samples/starttls/sieve.cdx.json) | Loopback fixture | 1.2, 1.3 | `X25519MLKEM768` | **695 (C)** |
| [`nntp`](../samples/starttls/nntp.cdx.json) | Loopback fixture | 1.2, 1.3 | `X25519MLKEM768` | **695 (C)** |
| [`postgres`](../samples/tls/postgres-after.cdx.json) | PostgreSQL | 1.3 | `X25519MLKEM768` | **795 (A)** |
| [`mysql`](../samples/starttls/mysql.cdx.json) | MySQL | 1.2, 1.3 | `secp256r1` | **605 (C)** |
| [`xmpp`](../samples/starttls/xmpp.cdx.json) | Loopback fixture | 1.2, 1.3 | `X25519MLKEM768` | **695 (C)** |
| [`xmpp-server`](../samples/starttls/xmpp-server.cdx.json) | Loopback fixture | 1.2, 1.3 | `X25519MLKEM768` | **695 (C)** |
| [`irc`](../samples/starttls/irc.cdx.json) | Loopback fixture | 1.2, 1.3 | `X25519MLKEM768` | **695 (C)** |
| [`ftp`](../samples/starttls/ftp.cdx.json) | Loopback fixture | 1.2, 1.3 | `X25519MLKEM768` | **695 (C)** |
| [`ldap`](../samples/starttls/ldap.cdx.json) | Loopback fixture | 1.2, 1.3 | `X25519MLKEM768` | **695 (C)** |
| [`telnet`](../samples/starttls/telnet.cdx.json) | Loopback fixture | 1.2, 1.3 | `X25519MLKEM768` | **695 (C)** |

All 14 runs earned **550 points** from the base (300), TLS 1.3 (140)
and AES-256-GCM (110). Three measurements explain the rest.

| Configuration | Key exchange | Leaf issuer signature | Legacy bonus | Total |
| --- | ---: | ---: | ---: | ---: |
| GreenMail | +40 | 0 | 0 | **590 (D)** |
| MySQL | +35 | +20 | 0 | **605 (C)** |
| Loopback fixtures | +125 | +20 | 0 | **695 (C)** |
| PostgreSQL with hybrid exchange | +125 | +90 | +30 | **795 (A)** |

GreenMail presented an RSA certificate without a recorded leaf role or
chain position. QuReddy could not attribute a leaf signature to the
endpoint. MySQL and the loopback fixtures supplied an RSA-2048 issuer
key. PostgreSQL supplied an ML-DSA-87 leaf signature.

The other 13 scans accepted TLS 1.2 and had gaps in the legacy checks.
Only PostgreSQL met the [coverage rule](#5-failure-and-coverage-states)
for a 30-point bonus.

For a new run, read `qureddy:target.starttls_mode` in the
[CBOM metadata](cbom.md#3-metadata). A graded result includes
`qureddy:scan.quscore` and `qureddy:scan.quscore_rating`. Read the
TLS versions from the [protocol components](cbom.md#protocols).

### 3.2 PostgreSQL comparison

The [archived comparison](../quscore-methods.md#8-archived-scoring) used one
PostgreSQL listener. We changed only [`ssl_groups`](https://www.postgresql.org/docs/current/runtime-config-connection.html#GUC-SSL-GROUPS).
Both scans used `--starttls postgres` and the same ML-DSA-87 server
certificate. The TLS version and cipher suite stayed fixed.

| Before · X25519 | After · X25519MLKEM768 |
| :---: | :---: |
| [![QuScore 710 B with all five factors](../images/postgres-before.png)](../images/postgres-before.png) | [![QuScore 795 A with all five factors](../images/postgres-after.png)](../images/postgres-after.png) |
| [Download the original CBOM](../samples/tls/postgres-before.cdx.json) | [Download the hybrid CBOM](../samples/tls/postgres-after.cdx.json) |

| Measurement | Before | After |
| --- | --- | --- |
| `ssl_groups` | `X25519:prime256v1` | `X25519MLKEM768:X25519:prime256v1` |
| Base | 300 | 300 |
| TLS 1.3 | +140 | +140 |
| `TLS_AES_256_GCM_SHA384` | +110 | +110 |
| ML-DSA-87 leaf signature | +90 | +90 |
| Clean legacy bonus | +30 | +30 |
| Key exchange | +40 | +125 |
| **QuScore** | **710 (B)** | **795 (A)** |

**The entire 85-point increase came from key exchange.** ML-DSA-87
authenticated the server in both runs. Adding ML-KEM-768 raised the exchange
contribution from 40 to 125 points. A separate probe confirmed that the
listener still accepted X25519 alone.

Setting `ssl_groups` to `MLKEM1024` raised the exchange contribution to 180.
The [third assessment](../samples/tls/postgres-pure.cdx.json) reached
**850 (A+)**. One TLS 1.3 handshake combined ML-KEM-1024, AES-256-GCM
and ML-DSA-87. The same listener supplied the required leaf key and issuer
signature and rejected TLS 1.0 through 1.2. This configuration requires a
client that supports ML-KEM-1024.

From the repository root, compare all three CBOMs. Each row identifies
the file, factor and points.

```bash
jq -r '
  .metadata.properties[]
  | select(.name == "qureddy:scan.quscore_factors")
  | .value | fromjson | .factors[]
  | [input_filename, .factor, .points] | @tsv
' docs/samples/tls/postgres-*.cdx.json
```

[Compare the two handshakes](../images/postgres-comparison.png) ·
[See the ML-KEM-1024 run](../how-to/sample-output.md#postgresql-over-starttls)

### 3.3 SMTP handshake

This separate OpenSSL example shows a verified connection to
`smtp.gmail.com:587`. The SMTP row in §3.1 uses a local GreenMail server.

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
| `summary.quscore.factors` | Contributions to a [TLS path grade](../quscore-methods.md#scoring-pillars) when assessed |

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

QuReddy permits the optional [legacy OpenSSL helper](../architecture/legacy-openssl.md#coverage-and-limits)
for `smtp`, `pop3`, `imap` and `ftp`. It also permits `xmpp` when SNI
is absent. When the primary probes reach the service, the primary runtime
can continue even if QuReddy skips the helper. For a missing, disabled
or incompatible helper, the
[collector](../../src/qureddy/scanners/tls/_optional_axes.py) records a
`not_testable` observation for `tls.legacy.protocol`.

A STARTTLS scan with a missing or disabled helper cannot establish the
legacy rejections required for [A+](../quscore-methods.md#what-qualifies-a-tls-path-for-a-higher-grade).
The one exception for an incompatible helper requires a single
`starttls_unsupported_by_runtime` marker and conclusive primary checks.
On the same listener, the same primary OpenSSL runtime must negotiate
TLS 1.3 and separately confirm rejection of TLS 1.0, 1.1 and 1.2 using
the same upgrade mode. Each rejection needs a distinct evidence ID.
A timeout, another gap or any acceptance of an older version blocks
the exception. The coverage receipt remains in the report.

The [recorded PostgreSQL runs](#32-postgresql-comparison) satisfied
those checks. The archived reports included a 30-point bonus.
The current method uses the rejections only for grade eligibility.

A failed OpenSSL invocation alone cannot establish a server refusal.
Check the [failure category](failure-categories.md#1-category-table) and
per-probe evidence. A skipped probe cannot establish that the service
rejected a suite.

## 6. Related references

- [CLI reference](cli.md)
- [JSON output reference](json-schema.md)
- [CBOM reference](cbom.md)
- [Scanner contract](scan-contract.md)
