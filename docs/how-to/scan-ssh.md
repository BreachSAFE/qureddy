# How to scan an SSH / SFTP endpoint

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

`qureddy scan ssh` checks an SSH endpoint's post-quantum readiness. This is the
scanner for SFTP file-transfer endpoints; the harvest-now-decrypt-later
exposure for data moving over SSH.

## Contents

1. [Scan an endpoint](#1-scan-an-endpoint)
2. [OpenSSL is not required](#2-openssl-is-not-required)
3. [Machine output](#3-machine-output)
4. [Read the verdict](#4-read-the-verdict)
5. [Scan an allowlisted endpoint](#5-scan-an-allowlisted-endpoint)
6. [Related documentation](#6-related-documentation)

## 1. Scan an endpoint

```bash
qureddy scan ssh github.com
```

Default port is 22. For a non-standard SFTP port:

```bash
qureddy scan ssh sftp.vendor.example.com:2222
```

## 2. OpenSSL is not required

Unlike `scan tls`, the SSH scanner needs no OpenSSL binary. SSH transmits its
offered algorithms in the cleartext handshake, so QuReddy reads them with a
plain socket. The LibreSSL-on-macOS problem that affects `scan tls` does not
apply here.

[![QuReddy exchanges identification strings with the server, reads the server KEXINIT packet and closes the connection. The report describes offered algorithms.](../diagrams/scanners/ssh-before-login.svg)](../diagrams/scanners/ssh-before-login.svg)

<details>
<summary>What the SSH scanner reads before login</summary>

```mermaid
sequenceDiagram
    accTitle: What the SSH scanner reads before login
    accDescr: QuReddy exchanges identification strings with the server, reads the server KEXINIT packet and closes the connection. The report describes offered algorithms.
    participant Q as QuReddy
    participant S as SSH or SFTP server
    Q->>S: Open TCP connection
    S-->>Q: Server identification
    Q->>S: Client identification
    S-->>Q: KEXINIT algorithm lists
    Q->>S: Close connection before login
    Note over Q,S: Evidence covers the server offer
```

</details>

## 3. Machine output

```bash
qureddy scan ssh github.com --format json > github-ssh.json
qureddy scan ssh github.com --format cbom > github-ssh.cbom.json
```

## 4. Read the verdict

| Readiness | Meaning |
|---|---|
| `transitional_hybrid` | PQ hybrid KEX offered (`mlkem768x25519` / `sntrup761x25519`); current best practice |
| `quantum_vulnerable` | classical KEX only; harvest-now-decrypt-later exposure |
| `classically_weak` | a deprecated/weak host key (e.g. `ssh-dss`) is offered; fix first |

The [SSH offer score](../quscore.md#11-ssh-offers) also considers ciphers
and message authentication codes (MACs). Check which algorithms lower each
factor. The client disconnects before login, so an offered hybrid exchange
cannot establish what a particular SFTP transfer used.

## 5. Scan an allowlisted endpoint

Vendor SFTP endpoints are usually IP-allowlisted; the far end only accepts
connections from your known addresses, and your inbound SFTP server only
accepts the vendor's. Run `qureddy scan ssh` **from inside your allowlisted
network** (a jump host / an allowlisted source IP), not from the public
internet, or the connection will be filtered.

## 6. Related documentation

- [How to generate a CBOM](generate-a-cbom.md)
- [CLI reference](../reference/cli.md)
