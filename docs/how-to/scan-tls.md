<!-- SPDX-License-Identifier: LicenseRef-QuReddy-1.0 -->

# How to scan a TLS endpoint

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

`qureddy scan tls` checks a TLS endpoint's post-quantum cryptographic readiness. QuReddy probes both direct TLS connections and application-layer STARTTLS upgrades (SMTP, IMAP, LDAP, PostgreSQL, MySQL, and others). The scanner collects evidence on key exchange algorithms, cipher suites, certificate signatures, and identifies classical-only or weak paths. Results describe the endpoint observed at scan time; they are not a guarantee of future availability or security.

## Contents

1. [Prerequisites](#1-prerequisites)
2. [Scan a direct TLS endpoint](#2-scan-a-direct-tls-endpoint)
3. [Scan a STARTTLS endpoint](#3-scan-a-starttls-endpoint)
4. [Machine output](#4-machine-output)
5. [Read the verdict](#5-read-the-verdict)
6. [Troubleshoot](#6-troubleshoot)
7. [Custom SNI](#7-custom-sni)
8. [Related documentation](#8-related-documentation)

## 1. Prerequisites

Install QuReddy with Python 3.15 or newer. TLS scans require a separate OpenSSL 3.5.x LTS binary (minimum 3.5.8):

```bash
qureddy --version
openssl version
openssl list -tls1_3 -tls-groups | grep X25519MLKEM768
```

If OpenSSL 3.5.x is not on `PATH`, select it explicitly:

```bash
export QUREDDY_OPENSSL=/absolute/path/to/openssl
qureddy scan tls github.com
```

SSH scans do not require OpenSSL. See [How to scan an SSH endpoint](scan-ssh.md) for SSH-only targets.

## 2. Scan a direct TLS endpoint

Default port is 443. Scan a web endpoint:

```bash
qureddy scan tls github.com
```

Scan a non-standard HTTPS port:

```bash
qureddy scan tls pq.cloudflareresearch.com:8443
```

The scanner probes three lanes:

- **Hybrid PQ key exchange**: TLS 1.3 with `X25519MLKEM768` (best practice)
- **Classical TLS 1.3**: baseline control group
- **Legacy protocols**: TLS 1.0, 1.1, 1.2 enumeration and weak cipher detection

The result records all three probe lanes so you can see the full posture: what a modern client gets, what legacy clients accept, and where the gaps are.

## 3. Scan a STARTTLS endpoint

STARTTLS allows a client to request encryption on a cleartext application protocol. The endpoint starts with a plaintext exchange (SMTP `EHLO`, LDAP `StartTLSRequest`, etc.) and then upgrades to TLS.

```mermaid
flowchart TD
    accTitle: Choose the right TLS probe for IMAP
    accDescr: On the usual IMAPS port, TLS starts immediately. On the cleartext IMAP port, choose the IMAP STARTTLS profile and check that the server accepts the upgrade before examining TLS.
    Service{"Which IMAP listener?"}:::focus
    Service -->|IMAPS on 993| Direct["Start TLS directly"]
    Service -->|IMAP on 143| Upgrade["Use --starttls imap"]
    Upgrade --> Accepted{"Upgrade accepted?"}
    Accepted -->|No| Failure["Inspect upgrade failure"]
    Accepted -->|Yes| Handshake["Check the TLS handshake"]:::result
    Direct --> Handshake
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

Probe the cleartext service port with the application profile. Public endpoints can change or restrict access, so use an endpoint you are authorized to test:

```bash
qureddy scan tls smtp.gmail.com:587 --starttls smtp
qureddy scan tls imap.gmail.com:143 --starttls imap
qureddy scan tls pop.gmail.com:110 --starttls pop3
qureddy scan tls conversations.im:5222 --starttls xmpp
qureddy scan tls ftp.kernel.org:21 --starttls ftp
```

Supported profiles:

| Profile | Port example | Upgrade command |
|---|---|---|
| `smtp` | 587 (submission) or 25 (MTA) | `STARTTLS` |
| `imap` | 143 | `STARTTLS` |
| `pop3` | 110 | `STLS` |
| `ldap` | 389 | `StartTLSRequest` |
| `postgres` | 5432 | `SSLRequest` |
| `mysql` | 3306 | `CLIENT_SSL` capability |
| `xmpp` | 5222 (client) or 5269 (server) | `STARTTLS` on stream |
| `xmpp-server` | 5269 | `STARTTLS` on server stream |
| `ftp` | 21 | `AUTH TLS` |
| `lmtp` | 24 | `STARTTLS` |
| `nntp` | 119 | `STARTTLS` |
| `sieve` | 4190 | `STARTTLS` on ManageSieve |
| `telnet` | 23 | `WILL STARTTLS` |
| `irc` | 6667 | `STARTTLS` |

The scanner records the application-layer upgrade handshake, the TLS session that follows, and the cryptographic posture of both. A successful CLI parse only confirms that the profile is accepted locally; inspect the result to determine whether the remote upgrade actually completed.

A direct TLS scan on port 636 (LDAPS) or 993 (IMAPS) is **not** the same as STARTTLS on 389 or 143. Direct TLS connections skip the application upgrade exchange. Use `--starttls ldap` to test the upgrade path explicitly.

## 4. Machine output

All formats derive from one canonical scan result:

```bash
qureddy scan tls www.example.com --format json > tls.json
qureddy scan tls www.example.com --format jsonl > tls.jsonl
qureddy scan tls www.example.com --format cbom > tls.cdx.json
qureddy scan tls www.example.com --format rich
qureddy scan tls www.example.com --output-dir evidence/scan
```

Each command starts a new scan. Use `--output-dir` to compare formats
from one connection assessment. The default bundle contains `scan.json`,
`scan.jsonl`, `scan.cdx.json`, `scan.csv`, `scan.rich.txt`, `scan.md`,
`cbom.md` and `manifest.json`. Check the manifest for additional
certificate files.

For STARTTLS:

```bash
qureddy scan tls smtp.gmail.com:587 --starttls smtp --format json > smtp.json
qureddy scan tls smtp.gmail.com:587 --starttls smtp --output-dir evidence/smtp-upgrade
```

## 5. Read the verdict

| Readiness | Meaning |
|---|---|
| `transitional_hybrid` | PQ hybrid key exchange available (`X25519MLKEM768`); current best practice |
| `quantum_vulnerable` | classical key exchange only; harvest-now-decrypt-later exposure |
| `classically_weak` | weak or deprecated cipher suites accepted; fix first |

The scanner checks three dimensions:

- **Key exchange**: Is a PQ hybrid group offered?
- **Cipher suite**: Are strong authenticated encryption modes available?
- **Certificate signature**: Which signature algorithms are present on the leaf and chain? RSA and ECDSA are classical signature algorithms; they are observed and reported, not classified as post-quantum-resistant.

Each dimension contributes to the readiness assessment. A classical-only endpoint rates `quantum_vulnerable`. A hybrid endpoint that accepts weak ciphers for legacy clients still rates the cipher finding separately so you can distinguish the PQ readiness from the legacy exposure.

## 6. Troubleshoot

| Exit | Meaning | Action |
| ---: | --- | --- |
| `0` | Scan completed; inspect the structured result | Readiness or findings may warrant action |
| `2` | Target unreachable, TLS handshake failed, or malformed response | Verify DNS, firewall, certificate chain, and OpenSSL output |
| `3` | Local OpenSSL dependency missing, too old, or lacks `X25519MLKEM768` | Install OpenSSL 3.5.x LTS (minimum 3.5.8) or set `QUREDDY_OPENSSL` |
| `4` | Target or option syntax is invalid | Correct the command |

For detailed diagnostics:

```bash
qureddy scan tls example.com -vv
```

Diagnostic logs go to standard error. Keep stdout separate for machine parsing:

```bash
qureddy scan tls example.com --format json > scan.json 2> scan.log
```

If OpenSSL reports a capability error:

```bash
"${QUREDDY_OPENSSL:-openssl}" version
"${QUREDDY_OPENSSL:-openssl}" list -tls1_3 -tls-groups
```

Confirm the version is 3.5.x (minimum 3.5.8) and the group list includes `X25519MLKEM768`.

## 7. Custom SNI

By default, QuReddy uses the hostname as the Server Name Indication (SNI). Override it when the certificate is bound to a different name:

```bash
qureddy scan tls 192.0.2.10 --sni www.example.com
```

This is common in multi-tenant hosting: the IP address doesn't match the certificate hostname, so explicit SNI tells the server which certificate to present.

## 8. Related documentation

- [TLS service profiles reference](../reference/starttls-profiles.md)
- [Exit codes reference](../reference/exit-codes.md)
- [Use cases and live examples](use-cases.md)
- [JSON output reference](../reference/json-schema.md)
- [How to generate a CBOM](generate-a-cbom.md)
- [CLI reference](../reference/cli.md)
