# Scan an IP target with a custom SNI

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

This guide covers scanning a TLS endpoint by IP address when you need to address a specific virtual host. Use it when you're scanning behind a load balancer, testing a non-default vhost, or auditing infrastructure where DNS doesn't resolve to the IP you want to hit.

## Contents

1. [Prerequisites](#1-prerequisites)
2. [Run the scan](#2-run-the-scan)
3. [Verify the normalized target](#3-verify-the-normalized-target)
4. [Inspect the OpenSSL arguments](#4-inspect-the-openssl-arguments)
5. [Common variations](#5-common-variations)
6. [Why SNI matters](#6-why-sni-matters)
7. [Related documentation](#7-related-documentation)

## 1. Prerequisites

- A working `qureddy` install ([tutorial](../tutorials/your-first-scan.md))
- The IP address you want to scan
- The hostname the server expects in the TLS SNI extension

## 2. Run the scan

```bash
qureddy scan tls 1.1.1.1:443 --sni one.one.one.one
```

QuReddy connects to `1.1.1.1` on port 443 and sends `one.one.one.one` as the SNI. Without `--sni`, an IP target sends no SNI at all and most servers refuse the handshake.

## 3. Verify the normalized target

```mermaid
sequenceDiagram
    accTitle: How the IP address and server name reach a virtual host
    accDescr: In a successful example, QuReddy opens TCP to the specified address. The TLS ClientHello carries the separate SNI hostname so the server can choose a virtual host.
    participant Q as QuReddy
    participant S as TLS server
    Q->>S: Connect to 1.1.1.1 on TCP port 443
    Q->>S: Send ClientHello with SNI one.one.one.one
    S->>S: Select the matching virtual host
    S-->>Q: Return TLS handshake and certificate
    Note over Q,S: The target IP and SNI remain separate fields
```

In the output, the `target` row shows what QuReddy actually scanned:

```
 target            tls://1.1.1.1:443
 sni               one.one.one.one
```

If the SNI line is missing or wrong, the flag was malformed; re-check the command.

## 4. Inspect the OpenSSL arguments

If you need to verify the SNI made it onto the wire:

```bash
qureddy scan tls 1.1.1.1:443 --sni one.one.one.one -vvv
```

The "Commands run" panel shows the `-servername one.one.one.one` argument passed to `openssl s_client`.

## 5. Common variations

**IPv4 with non-default port:**

```bash
qureddy scan tls 1.1.1.1:8443 --sni one.one.one.one
```

**IPv6 (use bracket notation):**

```bash
qureddy scan tls "[2606:4700:4700::1111]:443" --sni one.one.one.one
```

**JSON output** (when scripting):

```bash
qureddy scan tls 1.1.1.1:443 --sni one.one.one.one --format json
```

## 6. Why SNI matters

When you scan a hostname like `www.google.com`, the hostname doubles as the SNI. When you scan an IP, there's no hostname to use, so QuReddy sends no SNI by default.

Most modern web servers refuse to complete the handshake without a valid SNI; they don't know which virtual host's certificate to present. This is why an IP scan without `--sni` typically fails with `tls_handshake_failed` or `sni_required_or_wrong`. Specifying `--sni` tells QuReddy what to put in the TLS ClientHello so the server can route the request to the right vhost.

## 7. Related documentation

- [Reference: CLI options](../reference/cli.md); full `--sni` syntax
- [Reference: Failure categories](../reference/failure-categories.md); what `sni_required_or_wrong` means and when it fires
